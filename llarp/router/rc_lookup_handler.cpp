#include <llarp/util/alloc.h>
#include <chrono>
#include <llarp/router/rc_lookup_handler.hpp>

#include <llarp/link/i_link_manager.hpp>
#include <llarp/link/server.hpp>
#include <llarp/crypto/crypto.hpp>
#include <llarp/service/context.hpp>
#include <llarp/router_contact.hpp>
#include <llarp/util/types.hpp>
#include <llarp/util/thread/threading.hpp>
#include <llarp/nodedb.hpp>
#include <llarp/dht/context.hpp>
#include <llarp/router/abstractrouter.hpp>

#include <iterator>
#include <functional>
#include <random>

namespace llarp
{
  static auto logcat = log::Cat("router");

  void
  RCLookupHandler::AddValidRouter(const RouterID& router)
  {
    util::Lock l(_mutex);
    whitelistRouters.insert(router);
  }

  void
  RCLookupHandler::RemoveValidRouter(const RouterID& router)
  {
    util::Lock l(_mutex);
    whitelistRouters.erase(router);
  }

  static void
  loadColourList(std::unordered_set<RouterID>& beigelist, const std::vector<RouterID>& new_beige)
  {
    beigelist.clear();
    beigelist.insert(new_beige.begin(), new_beige.end());
  }

  void
  RCLookupHandler::SetRouterWhitelist(
      const std::vector<RouterID>& whitelist,
      const std::vector<RouterID>& greylist,
      const std::vector<RouterID>& greenlist)
  {
    if (whitelist.empty())
      return;
    util::Lock l(_mutex);

    loadColourList(whitelistRouters, whitelist);
    loadColourList(greylistRouters, greylist);
    loadColourList(greenlistRouters, greenlist);

    log::info(
        logcat, "lokinet service node list now has {} active routers", whitelistRouters.size());
  }

  bool
  RCLookupHandler::HaveReceivedWhitelist() const
  {
    util::Lock l(_mutex);
    return not whitelistRouters.empty();
  }

  RCLookupHandler::~RCLookupHandler()
  {
    std::unordered_map<RouterID, WaitersQueue> remaining;
    {
      util::Lock l(_mutex);
      remaining = std::exchange(pendingWaiters, {});
    }
    const RCRequestOutcome outcome{.rc = std::nullopt, .result = RCRequestResult::RouterNotFound};
    for (auto& [router, waiters] : remaining)
    {
      for (auto* waiter : waiters)
      {
        waiter->outcome = outcome;
        if (auto h = std::exchange(waiter->handle, {}))
          h.resume();
      }
    }
  }

  bool
  RCLookupHandler::LookupWaiter::await_suspend(std::coroutine_handle<> h)
  {
    if (not owner._logicActor.running())
    {
      outcome = RCRequestOutcome{std::nullopt, RCRequestResult::RouterNotFound};
      return false;
    }
    handle = h;
    bool shouldDoLookup = false;
    {
      util::Lock l(owner._mutex);
      auto itr_pair = owner.pendingWaiters.emplace(router, WaitersQueue{});
      itr_pair.first->second.push_back(this);
      shouldDoLookup = itr_pair.second;
    }
    if (shouldDoLookup)
      owner._logicActor.dispatch([&o = owner, r = router] { return o.DoLookup(r); });
    return true;
  }

  runtime::Task<RCRequestOutcome>
  RCLookupHandler::GetRC(RouterID router, bool forceLookup)
  {
    if (not router.IsValidIdentity())
    {
      log::warning(logcat, "refusing RC lookup for invalid identity {}", router);
      co_return RCRequestOutcome{std::nullopt, RCRequestResult::InvalidRouter};
    }

    if (not forceLookup)
    {
      if (const auto maybe = co_await _nodedb->Get(router); maybe.has_value())
      {
        if (not co_await _logicActor.schedule())
          co_return RCRequestOutcome{std::nullopt, RCRequestResult::RouterNotFound};
        FinalizeRequest(router, &*maybe, RCRequestResult::Success);
        co_return RCRequestOutcome{maybe, RCRequestResult::Success};
      }
      if (not co_await _logicActor.schedule())
        co_return RCRequestOutcome{std::nullopt, RCRequestResult::RouterNotFound};
    }

    co_return co_await LookupWaiter{.owner = *this, .router = router};
  }

  runtime::Task<void>
  RCLookupHandler::FetchRC(RouterID router)
  {
    (void)co_await GetRC(router, true);
  }

  void
  RCLookupHandler::LaunchLookup(RouterID router)
  {
    _logicActor.dispatch([this, router] { return FetchRC(router); });
  }

  runtime::Task<void>
  RCLookupHandler::DoLookup(RouterID router)
  {
    if (not _logicActor.running())
    {
      FinalizeRequest(router, nullptr, RCRequestResult::RouterNotFound);
      co_return;
    }
    try
    {
      if (not co_await _logicActor.defer())
      {
        FinalizeRequest(router, nullptr, RCRequestResult::RouterNotFound);
        co_return;
      }
    }
    catch (const runtime::ActorNotRunning&)
    {
      FinalizeRequest(router, nullptr, RCRequestResult::RouterNotFound);
      co_return;
    }

    // if we are a client try using the hidden service endpoints
    if (!isServiceNode)
    {
      log::info(logcat, "Lookup {} anonymously", router);
      std::vector<std::shared_ptr<service::Endpoint>> endpoints;
      _hiddenServiceContext->ForEachService(
          [&](const std::string&, const std::shared_ptr<service::Endpoint>& ep) -> bool {
            endpoints.push_back(ep);
            return true;
          });
      for (const auto& ep : endpoints)
      {
        if (auto res = co_await ep->LookupRouterAnon(router))
        {
          if (not _logicActor.running() or not co_await _logicActor.schedule())
          {
            FinalizeRequest(router, nullptr, RCRequestResult::RouterNotFound);
            co_return;
          }
          co_await HandleDHTLookupResult(router, std::move(*res));
          co_return;
        }
      }
      if (not _logicActor.running() or not co_await _logicActor.schedule())
      {
        FinalizeRequest(router, nullptr, RCRequestResult::RouterNotFound);
        co_return;
      }
      log::warning(logcat, "cannot lookup {} anonymously", router);
    }

    _routerLookupTimes[router] = std::chrono::steady_clock::now();
    auto res = co_await _dht->impl->LookupRouter(router);
    if (not _logicActor.running() or not co_await _logicActor.schedule())
    {
      FinalizeRequest(router, nullptr, RCRequestResult::RouterNotFound);
      co_return;
    }
    if (not res)
    {
      _routerLookupTimes.erase(router);
      FinalizeRequest(router, nullptr, RCRequestResult::RouterNotFound);
    }
    else
    {
      co_await HandleDHTLookupResult(router, std::move(*res));
    }
  }

  bool
  RCLookupHandler::IsGreylisted(const RouterID& remote) const
  {
    if (_strictConnectPubkeys.size() && _strictConnectPubkeys.count(remote) == 0
        && !RemoteInBootstrap(remote))
    {
      return false;
    }

    if (not useWhitelist)
      return false;

    util::Lock lock{_mutex};

    return greylistRouters.count(remote);
  }

  bool
  RCLookupHandler::IsGreenlisted(const RouterID& remote) const
  {
    util::Lock lock{_mutex};
    return greenlistRouters.count(remote);
  }

  bool
  RCLookupHandler::IsRegistered(const RouterID& remote) const
  {
    util::Lock lock{_mutex};
    return whitelistRouters.count(remote) || greylistRouters.count(remote)
        || greenlistRouters.count(remote);
  }

  bool
  RCLookupHandler::PathIsAllowed(const RouterID& remote) const
  {
    if (_strictConnectPubkeys.size() && _strictConnectPubkeys.count(remote) == 0
        && !RemoteInBootstrap(remote))
    {
      return false;
    }

    if (not useWhitelist)
      return true;

    util::Lock lock{_mutex};

    return whitelistRouters.count(remote);
  }

  bool
  RCLookupHandler::SessionIsAllowed(const RouterID& remote) const
  {
    if (_strictConnectPubkeys.size() && _strictConnectPubkeys.count(remote) == 0
        && !RemoteInBootstrap(remote))
    {
      return false;
    }

    if (not useWhitelist)
      return true;

    util::Lock lock{_mutex};

    return whitelistRouters.count(remote) or greylistRouters.count(remote);
  }

  runtime::Task<bool>
  RCLookupHandler::CheckRC(RouterContact rc) const
  {
    if (not SessionIsAllowed(rc.pubkey))
    {
      _dht->impl->DelRCNodeAsync(dht::Key_t{rc.pubkey});
      co_return false;
    }

    if (not rc.pubkey.IsValidIdentity() or not rc.Verify(_dht->impl->Now()))
    {
      log::warning(logcat, "RC for {} is invalid", RouterID(rc.pubkey));
      _dht->impl->DelRCNodeAsync(dht::Key_t{rc.pubkey});
      co_return false;
    }

    if (auto* router = _dht->impl->GetRouter();
        router and co_await router->IsInvalidRelay(rc.pubkey))
    {
      log::warning(logcat, "RC for {} is invalid", RouterID(rc.pubkey));
      _dht->impl->DelRCNodeAsync(dht::Key_t{rc.pubkey});
      co_return false;
    }

    // update nodedb if required
    if (rc.IsPublicRouter())
    {
      log::debug(logcat, "Adding or updating RC for {} to nodedb and dht.", RouterID(rc.pubkey));
      auto& dbActor = _nodedb->actor();
      dbActor.dispatch([db = _nodedb, contact = rc] { return db->PutIfNewer(contact); });
      _dht->impl->PutRCNodeAsync(rc);
    }

    co_return true;
  }

  size_t
  RCLookupHandler::NumberOfStrictConnectRouters() const
  {
    return _strictConnectPubkeys.size();
  }

  bool
  RCLookupHandler::GetRandomWhitelistRouter(RouterID& router) const
  {
    util::Lock l(_mutex);

    const auto sz = whitelistRouters.size();
    auto itr = whitelistRouters.begin();
    if (sz == 0)
      return false;
    if (sz > 1)
      std::advance(itr, randint() % sz);
    router = *itr;
    return true;
  }

  bool
  RCLookupHandler::CheckRenegotiateValid(RouterContact newrc, RouterContact oldrc)
  {
    // mismatch of identity ?
    if (newrc.pubkey != oldrc.pubkey)
      return false;

    if (!SessionIsAllowed(newrc.pubkey))
      return false;

    if (not newrc.pubkey.IsValidIdentity() or not newrc.Verify(_dht->impl->Now()))
    {
      log::warning(logcat, "renegotiated RC for {} is invalid", RouterID(newrc.pubkey));
      _dht->impl->DelRCNodeAsync(dht::Key_t{newrc.pubkey});
      return false;
    }

    _worker.dispatch([this, newrc] { return CheckRC(newrc); });
    return true;
  }

  runtime::Task<void>
  RCLookupHandler::PeriodicUpdate(llarp_time_t now)
  {
    // try looking up stale routers
    std::unordered_set<RouterID> routersToLookUp;

    co_await _nodedb->VisitInsertedBefore(
        [&](const RouterContact& rc) {
          if (HavePendingLookup(rc.pubkey))
            return;
          routersToLookUp.insert(rc.pubkey);
        },
        now - RouterContact::UpdateInterval);

    if (not co_await _logicActor.schedule())
      co_return;

    for (const auto& router : routersToLookUp)
    {
      LaunchLookup(router);
    }

    co_await _nodedb->RemoveStaleRCs(
        _bootstrapRouterIDList, now - RouterContact::StaleInsertionAge);
    co_await _logicActor.schedule();
  }

  runtime::Task<void>
  RCLookupHandler::ExploreNetwork()
  {
    co_await _logicActor.schedule();

    constexpr size_t MinNonBootstrapPeers = 4;
    const size_t known = co_await _nodedb->NumLoaded();
    if (not co_await _logicActor.schedule())
      co_return;
    const size_t minKnownForBootstrap =
        _bootstrapRCList.size() + (isServiceNode ? 1 : 0) + MinNonBootstrapPeers;
    if (_bootstrapRCList.empty() && known == 0)
    {
      log::error(logcat, "we have no bootstrap nodes specified");
    }
    bool exploredBootstrap = false;
    if (not _bootstrapRCList.empty() && known < minKnownForBootstrap)
    {
      for (const auto& rc : _bootstrapRCList)
      {
        log::info(logcat, "Doing explore via bootstrap node: {}", RouterID(rc.pubkey));
        _dht->impl->ExploreNetworkVia(dht::Key_t{rc.pubkey});
      }
      exploredBootstrap = true;
    }

    if (useWhitelist)
    {
      static constexpr auto RerequestInterval = 10min;
      static constexpr size_t LookupPerTick = 5;

      std::vector<RouterID> candidates;
      const auto now = std::chrono::steady_clock::now();

      {
        // if we are using a whitelist look up a few routers we don't have
        util::Lock l(_mutex);
        for (const auto& r : whitelistRouters)
        {
          if (now > _routerLookupTimes[r] + RerequestInterval)
            candidates.emplace_back(r);
        }
      }

      std::vector<RouterID> lookupRouters;
      lookupRouters.reserve(LookupPerTick);
      for (const auto& r : candidates)
      {
        if (not co_await _nodedb->Has(r))
          lookupRouters.emplace_back(r);
      }

      if (not co_await _logicActor.schedule())
        co_return;

      if (lookupRouters.size() > LookupPerTick)
      {
        std::shuffle(lookupRouters.begin(), lookupRouters.end(), CSRNG{});
        lookupRouters.resize(LookupPerTick);
      }

      for (const auto& r : lookupRouters)
        LaunchLookup(r);
      co_return;
    }

    // explore via connected public peers (cap relays to a random subset per tick)
    constexpr size_t MaxRelayExplorePeers = 4;
    size_t explored = 0;
    auto peers = co_await _linkManager.GetPeers(true);
    co_await _logicActor.schedule();

    for (const auto& peer : peers)
    {
      if (isServiceNode && explored >= MaxRelayExplorePeers)
        break;
      if (!peer.established)
        continue;
      if (peer.rc.IsPublicRouter() && (_bootstrapRCList.find(peer.rc) == _bootstrapRCList.end()))
      {
        log::debug(logcat, "Doing explore via public node: {}", RouterID(peer.rc.pubkey));
        _dht->impl->ExploreNetworkVia(dht::Key_t{peer.rc.pubkey});
        ++explored;
      }
    }

    // Bootstrap is never a path edge; if every other peer is gone, explore via bootstrap.
    if (explored == 0 and not exploredBootstrap and not _bootstrapRCList.empty())
    {
      for (const auto& rc : _bootstrapRCList)
      {
        log::info(logcat, "Doing explore via bootstrap node: {}", RouterID(rc.pubkey));
        _dht->impl->ExploreNetworkVia(dht::Key_t{rc.pubkey});
      }
    }
  }

  void
  RCLookupHandler::Init(
      llarp_dht_context* dht,
      std::shared_ptr<NodeDB> nodedb,
      service::Context* hiddenServiceContext,
      const std::unordered_set<RouterID>& strictConnectPubkeys,
      const std::set<RouterContact>& bootstrapRCList,
      bool useWhitelist_arg,
      bool isServiceNode_arg)
  {
    _dht = dht;
    _nodedb = std::move(nodedb);
    _hiddenServiceContext = hiddenServiceContext;
    _strictConnectPubkeys = strictConnectPubkeys;
    _bootstrapRCList = bootstrapRCList;
    useWhitelist = useWhitelist_arg;
    isServiceNode = isServiceNode_arg;

    for (const auto& rc : _bootstrapRCList)
    {
      _bootstrapRouterIDList.insert(rc.pubkey);
    }
  }

  runtime::Task<void>
  RCLookupHandler::HandleDHTLookupResult(RouterID remote, std::vector<RouterContact> results)
  {
    if (not results.size())
    {
      FinalizeRequest(remote, nullptr, RCRequestResult::RouterNotFound);
      co_return;
    }

    if (not SessionIsAllowed(remote))
    {
      FinalizeRequest(remote, &results[0], RCRequestResult::InvalidRouter);
      co_return;
    }

    if (not co_await CheckRC(results[0]))
    {
      FinalizeRequest(remote, &results[0], RCRequestResult::BadRC);
      co_return;
    }

    FinalizeRequest(remote, &results[0], RCRequestResult::Success);
  }

  bool
  RCLookupHandler::HavePendingLookup(RouterID remote) const
  {
    util::Lock l(_mutex);
    return pendingWaiters.find(remote) != pendingWaiters.end();
  }

  bool
  RCLookupHandler::RemoteInBootstrap(const RouterID& remote) const
  {
    for (const auto& rc : _bootstrapRCList)
    {
      if (rc.pubkey == remote)
      {
        return true;
      }
    }
    return false;
  }

  void
  RCLookupHandler::FinalizeRequest(
      const RouterID& router, const RouterContact* const rc, RCRequestResult result)
  {
    WaitersQueue movedWaiters;
    {
      util::Lock l(_mutex);

      auto itr = pendingWaiters.find(router);

      if (itr != pendingWaiters.end())
      {
        movedWaiters.splice(movedWaiters.begin(), itr->second);
        pendingWaiters.erase(itr);
      }
    }  // lock

    const RCRequestOutcome outcome{rc ? std::optional<RouterContact>{*rc} : std::nullopt, result};
    for (auto* waiter : movedWaiters)
    {
      waiter->outcome = outcome;
      if (auto h = std::exchange(waiter->handle, {}))
        h.resume();
    }
  }

}  // namespace llarp
