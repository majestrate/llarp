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
#include <llarp/runtime/broadcast.hpp>

#include <iterator>
#include <functional>
#include <random>

namespace llarp
{
  static auto logcat = log::Cat("router");

  RCLookupHandler::RCLookupHandler(
      runtime::Actor& logicActor, runtime::Actor& worker, ILinkManager& linkManager)
      : _worker{worker}, _linkManager{linkManager}, _logicActor{logicActor}
  {}

  RCLookupHandler::~RCLookupHandler()
  {
    const RCRequestOutcome outcome{.rc = std::nullopt, .result = RCRequestResult::RouterNotFound};
    m_PendingLookups.resolve_all(outcome);
  }

  bool
  RCLookupHandler::RegisterLookup(
      const RouterID& router, runtime::Resolver<RCRequestOutcome>* resolver)
  {
    if (not _logicActor.running())
    {
      resolver->status =
          RCRequestOutcome{.rc = std::nullopt, .result = RCRequestResult::RouterNotFound};
      return false;
    }
    if (m_PendingLookups.register_resolver(router, resolver))
      _logicActor.dispatch([this, r = router] { return DoLookup(r); });
    return true;
  }

  runtime::Task<RCRequestOutcome>
  RCLookupHandler::GetRC(RouterID router, bool forceLookup)
  {
    if (not router.IsValidIdentity())
    {
      log::warning(logcat, "refusing RC lookup for invalid identity {}", router);
      co_return RCRequestOutcome{.rc = std::nullopt, .result = RCRequestResult::InvalidRouter};
    }

    if (not forceLookup)
    {
      if (const auto maybe = co_await _nodedb->Get(router); maybe.has_value())
      {
        const bool ok = co_await _logicActor.invoke([this, &router, &maybe] {
          FinalizeRequest(router, &*maybe, RCRequestResult::Success);
          return true;
        });
        if (not ok)
          co_return RCRequestOutcome{.rc = std::nullopt, .result = RCRequestResult::RouterNotFound};
        co_return RCRequestOutcome{.rc = maybe, .result = RCRequestResult::Success};
      }
    }

    co_return co_await _logicActor.invoke([this, &router]() -> runtime::Task<RCRequestOutcome> {
      co_return co_await m_PendingLookups.wait(
          router,
          [this, router] { _logicActor.dispatch([this, r = router] { return DoLookup(r); }); },
          RCRequestOutcome{.rc = std::nullopt, .result = RCRequestResult::RouterNotFound});
    });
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
          bool handled = false;
          try
          {
            handled = co_await _logicActor.invoke([this, &router, &res]() -> runtime::Task<bool> {
              co_await HandleDHTLookupResult(router, std::move(*res));
              co_return true;
            });
          }
          catch (const runtime::ActorNotRunning&)
          {
            handled = false;
          }
          if (not handled)
            FinalizeRequest(router, nullptr, RCRequestResult::RouterNotFound);
          co_return;
        }
      }
      bool ok = false;
      try
      {
        ok = co_await _logicActor.invoke([&router] {
          log::warning(logcat, "cannot lookup {} anonymously", router);
          return true;
        });
      }
      catch (const runtime::ActorNotRunning&)
      {
        ok = false;
      }
      if (not ok)
      {
        FinalizeRequest(router, nullptr, RCRequestResult::RouterNotFound);
        co_return;
      }
    }

    _routerLookupTimes[router] = std::chrono::steady_clock::now();
    auto res = co_await _dht->impl->LookupRouter(router);
    bool handled = false;
    try
    {
      handled = co_await _logicActor.invoke([this, &res, &router]() -> runtime::Task<bool> {
        if (not res)
        {
          _routerLookupTimes.erase(router);
          FinalizeRequest(router, nullptr, RCRequestResult::RouterNotFound);
        }
        else
        {
          co_await HandleDHTLookupResult(router, std::move(*res));
        }
        co_return true;
      });
    }
    catch (const runtime::ActorNotRunning&)
    {
      handled = false;
    }
    if (not handled)
      FinalizeRequest(router, nullptr, RCRequestResult::RouterNotFound);
  }

  bool
  RCLookupHandler::PathIsAllowed(const RouterID& remote) const
  {
    if (_strictConnectPubkeys.size() && _strictConnectPubkeys.count(remote) == 0
        && !RemoteInBootstrap(remote))
    {
      return false;
    }

    return true;
  }

  bool
  RCLookupHandler::SessionIsAllowed(const RouterID& remote) const
  {
    return PathIsAllowed(remote);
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
        [&](const RouterContact& rc) { routersToLookUp.insert(rc.pubkey); },
        now - RouterContact::UpdateInterval);

    co_await _logicActor.invoke([this, &routersToLookUp, &now]() -> runtime::Task<void> {
      for (const auto& router : routersToLookUp)
      {
        if (not HavePendingLookup(router))
          LaunchLookup(router);
      }

      co_await _nodedb->RemoveStaleRCs(
          _bootstrapRouterIDList, now - RouterContact::StaleInsertionAge);
    });
  }

  runtime::Task<void>
  RCLookupHandler::ExploreNetwork()
  {
    constexpr size_t MinNonBootstrapPeers = 4;
    const auto known =
        co_await _logicActor.invoke([this]() -> runtime::Task<std::optional<size_t>> {
          co_return co_await _nodedb->NumLoaded();
        });
    if (not known)
      co_return;

    bool exploredBootstrap = false;
    const bool ok = co_await _logicActor.invoke([this, &known, &exploredBootstrap] {
      const size_t minKnownForBootstrap =
          _bootstrapRCList.size() + (isServiceNode ? 1 : 0) + MinNonBootstrapPeers;
      if (_bootstrapRCList.empty() && *known == 0)
      {
        log::error(logcat, "we have no bootstrap nodes specified");
      }
      if (not _bootstrapRCList.empty() && *known < minKnownForBootstrap)
      {
        for (const auto& rc : _bootstrapRCList)
        {
          log::info(logcat, "Doing explore via bootstrap node: {}", RouterID(rc.pubkey));
          _dht->impl->ExploreNetworkVia(dht::Key_t{rc.pubkey});
        }
        exploredBootstrap = true;
      }
      return true;
    });
    if (not ok)
      co_return;

    // explore via connected public peers (cap relays to a random subset per tick)
    constexpr size_t MaxRelayExplorePeers = 4;
    size_t explored = 0;
    auto peers = co_await _linkManager.GetPeers(true);
    co_await _logicActor.invoke([this, &peers, &explored, &exploredBootstrap] {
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
    });
  }

  void
  RCLookupHandler::Init(
      llarp_dht_context* dht,
      std::shared_ptr<NodeDB> nodedb,
      service::Context* hiddenServiceContext,
      const std::unordered_set<RouterID>& strictConnectPubkeys,
      const std::set<RouterContact>& bootstrapRCList,
      bool isServiceNode_arg)
  {
    _dht = dht;
    _nodedb = std::move(nodedb);
    _hiddenServiceContext = hiddenServiceContext;
    _strictConnectPubkeys = strictConnectPubkeys;
    _bootstrapRCList = bootstrapRCList;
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

    const bool valid = co_await CheckRC(results[0]);
    try
    {
      co_await _logicActor.invoke([this, &remote, &results, valid] {
        FinalizeRequest(
            remote, &results[0], valid ? RCRequestResult::Success : RCRequestResult::BadRC);
      });
    }
    catch (const runtime::ActorNotRunning&)
    {
      FinalizeRequest(
          remote, &results[0], valid ? RCRequestResult::Success : RCRequestResult::BadRC);
    }
  }

  bool
  RCLookupHandler::HavePendingLookup(RouterID remote) const
  {
    return m_PendingLookups.contains(remote);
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
    const RCRequestOutcome outcome{
        .rc = rc ? std::optional<RouterContact>{*rc} : std::nullopt, .result = result};
    m_PendingLookups.resolve(_logicActor, router, outcome);
  }

}  // namespace llarp
