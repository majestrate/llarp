#include <llarp/util/alloc.h>
#include <llarp/dht/context.hpp>

#include <llarp/dht/explorenetworkjob.hpp>
#include <llarp/dht/hopstatslookup.hpp>
#include <llarp/dht/relayedrouterlookup.hpp>
#include <llarp/dht/relayedserviceaddresslookup.hpp>
#include <llarp/dht/relayedtaglookup.hpp>
#include <llarp/dht/messages/findrouter.hpp>
#include <llarp/dht/messages/gotintro.hpp>
#include <llarp/dht/messages/gotrouter.hpp>
#include <llarp/dht/messages/pubintro.hpp>
#include <llarp/dht/node.hpp>
#include <llarp/dht/publishservicejob.hpp>
#include <llarp/dht/recursiverouterlookup.hpp>
#include <llarp/service/endpoint_path_builder.hpp>
#include <llarp/dht/serviceaddresslookup.hpp>
#include <llarp/dht/taglookup.hpp>
#include <llarp/messages/dht_immediate.hpp>
#include <llarp/path/path.hpp>
#include <llarp/path/path_context.hpp>
#include <llarp/path/pathset.hpp>
#include <llarp/router/abstractrouter.hpp>
#include <llarp/routing/dht_message.hpp>
#include <llarp/nodedb.hpp>
#include <llarp/profiling.hpp>
#include <llarp/service/context.hpp>
#include <llarp/service/endpoint.hpp>
#include <llarp/router/i_rc_lookup_handler.hpp>
#include <llarp/util/decaying_hashset.hpp>
#include <unordered_set>
#include <vector>

namespace llarp::dht
{
  static auto logcat = log::Cat("dht");

  AbstractContext::~AbstractContext() = default;

  struct Context final : public AbstractContext
  {
    Context();

    ~Context() override = default;

    void
    StoreRC(const RouterContact rc) const override
    {
      auto* router = GetRouter();
      auto& logicActor = router->logicActor();
      logicActor.dispatch([router, rc] { return router->rcLookupHandler().CheckRC(rc); });
    }

    void
    LookupIntroSetRelayed(
        const Key_t& target,
        const Key_t& whoasked,
        uint64_t whoaskedTX,
        const Key_t& askpeer,
        uint64_t relayOrder) override;

    void
    LookupIntroSetDirect(
        const Key_t& target,
        const Key_t& whoasked,
        uint64_t whoaskedTX,
        const Key_t& askpeer) override;

    /// on behalf of whoasked request router with public key target from dht
    /// router with key askpeer
    void
    LookupRouterRecursive(
        const RouterID& target,
        const Key_t& whoasked,
        uint64_t whoaskedTX,
        const Key_t& askpeer) override;

    runtime::Task<std::optional<std::vector<RouterContact>>>
    LookupRouter(RouterID target) override
    {
      if (not target.IsValidIdentity())
        co_return std::nullopt;
      Key_t askpeer;
      if (!_nodes->FindClosest(Key_t(target), askpeer))
      {
        co_return std::nullopt;
      }
      const TXOwner asker(OurKey(), 0);
      const TXOwner peer(askpeer, ++ids);
      co_return co_await _pendingRouterLookups.NewTX(
          peer, asker, target, std::make_shared<RecursiveRouterLookup>(asker, target, this));
    }

    bool
    HasRouterLookup(const RouterID& target) const override
    {
      return pendingRouterLookups().HasLookupFor(target);
    }

    bool
    HasHopStatsLookup(const RouterID& target) const override
    {
      return _hopStatsLookupsInFlight.count(target) != 0
          or pendingHopStatsLookups().HasLookupFor(target);
    }

    runtime::Task<std::vector<HopStatsRecord>>
    LookupHopStats(RouterID target, std::optional<RouterID> peer) override;

    /// issue dht lookup for router via askpeer and send reply to local path
    void
    LookupRouterForPath(
        const RouterID& target, uint64_t txid, const PathID_t& path, const Key_t& askpeer) override;

    /// issue dht lookup for introset for addr via askpeer and send reply to
    /// local path
    void
    LookupIntroSetForPath(
        const Key_t& addr,
        uint64_t txid,
        const llarp::PathID_t& path,
        const Key_t& askpeer,
        uint64_t relayOrder) override;

    /// send a dht message to peer, if keepalive is true then keep the session
    /// with that peer alive for 10 seconds
    void
    DHTSendTo(const RouterID& peer, IMessage* msg, bool keepalive = true) override;

    /// get routers closest to target excluding requester
    runtime::Task<bool>
    HandleExploritoryRouterLookup(
        const Key_t& requester,
        uint64_t txid,
        const RouterID& target,
        std::vector<std::unique_ptr<IMessage>>& reply) override;

    /// handle rc lookup from requester for target
    runtime::Task<void>
    LookupRouterRelayed(
        const Key_t& requester,
        uint64_t txid,
        const Key_t& target,
        bool recursive,
        std::vector<std::unique_ptr<IMessage>>& replies) override;

    /// relay a dht message from a local path to the main network
    runtime::Task<bool>
    RelayRequestForPath(const llarp::PathID_t& localPath, const IMessage& msg) override;

    /// send introset to peer as R/S
    void
    PropagateLocalIntroSet(
        const PathID_t& from,
        uint64_t txid,
        const service::EncryptedIntroSet& introset,
        const Key_t& tellpeer,
        uint64_t relayOrder) override;

    /// send introset to peer from source with S counter and excluding peers
    void
    PropagateIntroSetTo(
        const Key_t& from,
        uint64_t txid,
        const service::EncryptedIntroSet& introset,
        const Key_t& tellpeer,
        uint64_t relayOrder) override;

    /// initialize dht context and explore every exploreInterval milliseconds
    void
    Init(const Key_t& us, AbstractRouter* router) override;

    /// get localally stored introset by service address
    std::optional<llarp::service::EncryptedIntroSet>
    GetIntroSetByLocation(const Key_t& location) const override;

    void
    handle_cleaner_timer();

    /// explore dht for new routers
    void
    Explore(size_t N = 3);

    llarp::AbstractRouter* router{nullptr};
    // for router contacts
    std::unique_ptr<Bucket<RCNode>> _nodes;

    // for introduction sets
    std::unique_ptr<Bucket<ISNode>> _services;

    Bucket<ISNode>*
    services() override
    {
      return _services.get();
    }

    bool allowTransit{false};

    bool&
    AllowTransit() override
    {
      return allowTransit;
    }
    const bool&
    AllowTransit() const override
    {
      return allowTransit;
    }

    Bucket<RCNode>*
    Nodes() const override
    {
      return _nodes.get();
    }

    void
    PutRCNodeAsync(const RCNode& val) override
    {
      auto& logicActor = router->logicActor();
      logicActor.dispatch([nodes = Nodes(), v = val] { nodes->PutNode(v); });
    }

    void
    DelRCNodeAsync(const Key_t& val) override
    {
      auto& logicActor = router->logicActor();
      logicActor.dispatch([nodes = Nodes(), v = val] { nodes->DelNode(v); });
    }

    const Key_t&
    OurKey() const override
    {
      return ourKey;
    }

    llarp::AbstractRouter*
    GetRouter() const override
    {
      return router;
    }

    PendingIntrosetLookups _pendingIntrosetLookups;
    PendingRouterLookups _pendingRouterLookups;
    PendingExploreLookups _pendingExploreLookups;
    // Must outlive _pendingHopStatsLookups: ~TXHolder() cancels and synchronously
    // resumes LookupHopStats(), whose InFlight guard erases from this set.
    std::unordered_set<RouterID> _hopStatsLookupsInFlight;
    PendingHopStatsLookups _pendingHopStatsLookups;

    PendingIntrosetLookups&
    pendingIntrosetLookups() override
    {
      return _pendingIntrosetLookups;
    }

    const PendingIntrosetLookups&
    pendingIntrosetLookups() const override
    {
      return _pendingIntrosetLookups;
    }

    PendingRouterLookups&
    pendingRouterLookups() override
    {
      return _pendingRouterLookups;
    }

    const PendingRouterLookups&
    pendingRouterLookups() const override
    {
      return _pendingRouterLookups;
    }

    PendingExploreLookups&
    pendingExploreLookups() override
    {
      return _pendingExploreLookups;
    }

    const PendingExploreLookups&
    pendingExploreLookups() const override
    {
      return _pendingExploreLookups;
    }

    PendingHopStatsLookups&
    pendingHopStatsLookups() override
    {
      return _pendingHopStatsLookups;
    }

    const PendingHopStatsLookups&
    pendingHopStatsLookups() const override
    {
      return _pendingHopStatsLookups;
    }

    uint64_t
    NextID() override
    {
      return ++ids;
    }

    llarp_time_t
    Now() const override;

    void
    ExploreNetworkVia(const Key_t& peer) override;

   private:
    template <typename Holder, typename K, typename TXPtr>
    void
    LaunchTX(
        Holder& holder, TXOwner askpeer, TXOwner whoasked, K k, TXPtr t, llarp_time_t timeout = 15s)
    {
      auto& logicActor = router->logicActor();
      logicActor.dispatch(
          [&holder, askpeer, whoasked, k = std::move(k), t = std::move(t), timeout]() mutable
              -> runtime::Task<void> {
            (void)co_await holder.NewTX(askpeer, whoasked, std::move(k), std::move(t), timeout);
          });
    }

    static runtime::Task<void>
    RunCleanerLoop(
        EventLoop_ptr loop, runtime::Actor& logic, std::weak_ptr<int> alive, Context& self)
    {
      auto repeater = loop->make_repeater();
      repeater->start(1s);
      while (co_await repeater->Wait())
      {
        if (alive.expired() or not logic.running())
          co_return;
        const bool ran = co_await logic.invoke([&alive, &self] {
          if (alive.expired())
            return false;
          self.handle_cleaner_timer();
          return true;
        });
        if (not ran or not loop->running())
          co_return;
        co_await loop->schedule();
      }
    }

    std::shared_ptr<int> _timer_keepalive;

    void
    CleanupTX();

    uint64_t ids;

    Key_t ourKey;
  };

  Context::Context()
  {
    randombytes((byte_t*)&ids, sizeof(uint64_t));
  }

  void
  Context::Explore(size_t N)
  {
    // ask N random peers for new routers
    log::debug(logcat, "Exploring network via {} peers", N);
    std::set<Key_t> peers;

    if (_nodes->GetManyRandom(peers, N))
    {
      for (const auto& peer : peers)
        ExploreNetworkVia(peer);
    }
    else
      log::error(logcat, "failed to select {} random nodes for exploration", N);
  }

  void
  Context::ExploreNetworkVia(const Key_t& askpeer)
  {
    uint64_t txid = ++ids;
    const TXOwner peer(askpeer, txid);
    const TXOwner whoasked(OurKey(), txid);
    const RouterID K(askpeer.as_array());
    LaunchTX(
        pendingExploreLookups(),
        peer,
        whoasked,
        K,
        std::make_shared<ExploreNetworkJob>(askpeer.Router(), this));
  }

  void
  Context::handle_cleaner_timer()
  {
    // clean up transactions
    CleanupTX();
    const llarp_time_t now = Now();

    if (_nodes)
    {
      // expire router contacts in memory
      auto& nodes = _nodes->nodes;
      auto itr = nodes.begin();
      while (itr != nodes.end())
      {
        if (itr->second.rc.IsExpired(now))
        {
          itr = nodes.erase(itr);
        }
        else
          ++itr;
      }
    }

    if (_services)
    {
      // expire intro sets
      auto& nodes = _services->nodes;
      auto itr = nodes.begin();
      while (itr != nodes.end())
      {
        if (itr->second.introset.IsExpired(now))
        {
          itr = nodes.erase(itr);
        }
        else
          ++itr;
      }
    }
  }

  runtime::Task<void>
  Context::LookupRouterRelayed(
      const Key_t& requester,
      uint64_t txid,
      const Key_t& target,
      bool recursive,
      std::vector<std::unique_ptr<IMessage>>& replies)
  {
    if (target == ourKey)
    {
      // we are the target, give them our RC
      replies.emplace_back(new GotRouterMessage(requester, txid, {router->rc()}, false));
      co_return;
    }
    if (not GetRouter()->SessionToRouterAllowed(target.Router()))
    {
      // explicitly not allowed
      replies.emplace_back(new GotRouterMessage(requester, txid, {}, false));
      co_return;
    }
    const auto rc = co_await GetRouter()->nodedb()->FindClosestTo(target);
    auto& logicActor = GetRouter()->logicActor();
    co_await logicActor.invoke([&, this] {
      const Key_t next(rc.pubkey);
      if (next == target)
      {
        // we know the target
        if (rc.ExpiresSoon(llarp::time_now_ms()))
        {
          // ask target for their rc to keep it updated
          LookupRouterRecursive(target.Router(), requester, txid, next);
        }
        else
        {
          // send reply with rc we know of
          replies.emplace_back(new GotRouterMessage(requester, txid, {rc}, false));
        }
      }
      else if (recursive)  // are we doing a recursive lookup?
      {
        // is the next peer we ask closer to the target than us?
        if ((next ^ target) < (ourKey ^ target))
        {
          // yes it is closer, ask neighbour recursively
          LookupRouterRecursive(target.Router(), requester, txid, next);
        }
        else
        {
          // no we are closer to the target so tell requester it's not there
          // so they switch to iterative lookup
          replies.emplace_back(new GotRouterMessage(requester, txid, {}, false));
        }
      }
      else
      {
        // iterative lookup and we don't have it tell them who is closer
        replies.emplace_back(new GotRouterMessage(requester, next, txid, false));
      }
    });
  }

  std::optional<llarp::service::EncryptedIntroSet>
  Context::GetIntroSetByLocation(const Key_t& key) const
  {
    auto itr = _services->nodes.find(key);
    if (itr == _services->nodes.end())
      return {};
    return itr->second.introset;
  }

  void
  Context::CleanupTX()
  {
    auto now = Now();
    log::trace(logcat, "DHT tick");

    pendingRouterLookups().Expire(now);
    _pendingIntrosetLookups.Expire(now);
    pendingExploreLookups().Expire(now);
    pendingHopStatsLookups().Expire(now);
  }

  void
  Context::Init(const Key_t& us, AbstractRouter* r)
  {
    router = r;
    ourKey = us;
    _nodes = std::make_unique<Bucket<RCNode>>(ourKey, llarp::randint);
    _services = std::make_unique<Bucket<ISNode>>(ourKey, llarp::randint);
    log::debug(logcat, "initialize dht with key {}", ourKey);
    // start cleanup timer
    _timer_keepalive = std::make_shared<int>(0);
    auto& logicActor = router->logicActor();
    router->loop()->spawn(RunCleanerLoop(router->loop(), logicActor, _timer_keepalive, *this));
  }

  void
  Context::DHTSendTo(const RouterID& peer, IMessage* msg, bool)
  {
    llarp::DHTImmediateMessage m;
    m.msgs.emplace_back(msg);
    auto task = router->QueueToOrQueue(peer, m);
    auto now = Now();
    auto& logicActor = router->logicActor();
    logicActor.dispatch(
        [r = router, peer, until = now + 1min, task = std::move(task)]() mutable
            -> runtime::Task<void> {
          (void)co_await std::move(task);
          co_await r->PersistSessionUntil(peer, until);
        });
  }

  // this function handles incoming DHT messages sent down a path by a client
  // note that IMessage here is different than that found in the routing
  // namespace. by the time this is called, we are inside
  // llarp::routing::DHTMessage::HandleMessage()
  runtime::Task<bool>
  Context::RelayRequestForPath(const llarp::PathID_t& id, const IMessage& msg)
  {
    llarp::routing::DHTMessage reply;
    if (not co_await msg.HandleMessage(router->dht(), reply.M))
      co_return false;
    auto& logicActor = router->logicActor();
    co_return co_await logicActor.invoke([this, &reply, &id]() -> runtime::Task<bool> {
      if (not reply.M.empty())
      {
        auto path = router->pathContext().GetByUpstream(RouterID{router->pubkey()}, id);
        if (not path)
          co_return false;
        co_return co_await path->SendRoutingMessage(reply, router);
      }
      co_return true;
    });
  }

  void
  Context::LookupIntroSetForPath(
      const Key_t& addr,
      uint64_t txid,
      const llarp::PathID_t& path,
      const Key_t& askpeer,
      uint64_t relayOrder)
  {
    const TXOwner asker(OurKey(), txid);
    const TXOwner peer(askpeer, ++ids);
    LaunchTX(
        _pendingIntrosetLookups,
        peer,
        asker,
        asker,
        std::make_shared<RelayedServiceAddressLookup>(path, txid, relayOrder, addr, this, askpeer));
  }

  void
  Context::PropagateIntroSetTo(
      const Key_t& from,
      uint64_t txid,
      const service::EncryptedIntroSet& introset,
      const Key_t& tellpeer,
      uint64_t relayOrder)
  {
    const TXOwner asker(from, txid);
    const TXOwner peer(tellpeer, ++ids);
    LaunchTX(
        _pendingIntrosetLookups,
        peer,
        asker,
        asker,
        std::make_shared<PublishServiceJob>(asker, introset, this, relayOrder));
  }

  void
  Context::PropagateLocalIntroSet(
      const PathID_t& from,
      uint64_t txid,
      const service::EncryptedIntroSet& introset,
      const Key_t& tellpeer,
      uint64_t relayOrder)
  {
    const TXOwner asker(OurKey(), txid);
    const TXOwner peer(tellpeer, ++ids);
    LaunchTX(
        _pendingIntrosetLookups,
        peer,
        asker,
        peer,
        std::make_shared<RelayedPublishServiceJob>(peer, from, txid, introset, this, relayOrder));
  }

  void
  Context::LookupIntroSetRelayed(
      const Key_t& addr,
      const Key_t& whoasked,
      uint64_t txid,
      const Key_t& askpeer,
      uint64_t relayOrder)
  {
    const TXOwner asker(whoasked, txid);
    const TXOwner peer(askpeer, ++ids);
    LaunchTX(
        _pendingIntrosetLookups,
        peer,
        asker,
        asker,
        std::make_shared<ServiceAddressLookup>(asker, addr, this, relayOrder));
  }

  void
  Context::LookupIntroSetDirect(
      const Key_t& addr, const Key_t& whoasked, uint64_t txid, const Key_t& askpeer)
  {
    const TXOwner asker(whoasked, txid);
    const TXOwner peer(askpeer, ++ids);
    LaunchTX(
        _pendingIntrosetLookups,
        peer,
        asker,
        asker,
        std::make_shared<ServiceAddressLookup>(asker, addr, this, 0),
        1s);
  }

  runtime::Task<bool>
  Context::HandleExploritoryRouterLookup(
      const Key_t& requester,
      uint64_t txid,
      const RouterID& target,
      std::vector<std::unique_ptr<IMessage>>& reply)
  {
    std::vector<RouterID> closer;
    const Key_t t(target.as_array());
    std::set<Key_t> foundRouters;
    if (!_nodes)
      co_return false;

    const size_t nodeCount = _nodes->size();
    if (nodeCount == 0)
    {
      log::error(logcat, "cannot handle exploritory router lookup, no dht peers");
      co_return false;
    }
    log::debug(logcat, "We have {} connected nodes into the DHT", nodeCount);
    // ourKey should never be in the connected list
    // requester is likely in the connected list
    // 4 or available connected nodes (excluding ourKey and requester), whatever is less
    const std::set<Key_t> exclude{ourKey, requester};
    const size_t availableNodes = _nodes->CountExcluding(exclude);
    if (availableNodes == 0
        || !_nodes->GetManyNearExcluding(
            t, foundRouters, std::min(availableNodes, size_t{4}), exclude))
    {
      log::error(
          logcat,
          "not enough dht nodes to handle exploritory router lookup, "
          "have {} dht peers ({} eligible)",
          nodeCount,
          availableNodes);
      co_return false;
    }
    for (const auto& f : foundRouters)
    {
      const RouterID id{f.data()};
      // discard shit routers
      if (co_await router->routerProfiling().IsBadForConnect(id))
        continue;
      closer.emplace_back(id);
    }
    auto& logicActor = router->logicActor();
    co_return co_await logicActor.invoke([&closer, &reply, &txid] {
      log::debug(logcat, "Gave {} routers for exploration", closer.size());
      reply.emplace_back(new GotRouterMessage(txid, std::move(closer), false));
      return true;
    });
  }

  runtime::Task<std::vector<HopStatsRecord>>
  Context::LookupHopStats(RouterID target, std::optional<RouterID> peer)
  {
    if (router->IsServiceNode())
      co_return {};
    auto& logicActor = router->logicActor();
    co_return co_await logicActor.invoke(
        [this, &logicActor, &target, &peer]() -> runtime::Task<std::vector<HopStatsRecord>> {
          if (HasHopStatsLookup(target))
            co_return {};

          const auto rc =
              co_await logicActor.invoke([this, &target] { return router->nodedb()->Get(target); });
          if (not logicActor.running() or not logicActor.on_actor() or not rc
              or not rc->SupportsHopStats())
            co_return {};
          if (not co_await logicActor.invoke([this, &target, &peer] {
                return router->routerProfiling().ShouldQueryHopStats(target, peer);
              }))
            co_return {};
          if (not logicActor.running() or not logicActor.on_actor() or HasHopStatsLookup(target))
            co_return {};

          _hopStatsLookupsInFlight.insert(target);
          struct InFlight
          {
            std::unordered_set<RouterID>& lookups;
            RouterID target;
            ~InFlight()
            {
              lookups.erase(target);
            }
          } inFlight{.lookups = _hopStatsLookupsInFlight, .target = target};

          const auto txid = ++ids;
          const bool direct =
              co_await logicActor.invoke([this, &target] { return router->HasSessionTo(target); });
          if (not logicActor.running() or not logicActor.on_actor())
            co_return {};

          path::Path_ptr path;
          if (not direct)
          {
            std::vector<service::Endpoint_ptr> endpoints;
            router->hiddenServiceContext().ForEachService(
                [&endpoints](const auto&, const service::Endpoint_ptr& ep) {
                  endpoints.push_back(ep);
                  return true;
                });
            for (const auto& ep : endpoints)
            {
              auto& epActor = ep->actor();
              path = co_await epActor.invoke(logicActor, [&ep, &target] {
                auto found = ep->Paths().GetPathByRouter(target, path::ePathRoleDHT);
                if (not found)
                  found = ep->Paths().GetPathByRouter(target);
                return found;
              });
              if (not logicActor.running() or not logicActor.on_actor())
                co_return {};
              if (path)
                break;
            }
            if (not path)
            {
              for (const auto& ep : endpoints)
              {
                path = co_await logicActor.invoke(
                    [&ep, &target] { return ep->Paths().BuildAndWaitAlignedTo(target); });
                if (not logicActor.running() or not logicActor.on_actor())
                  co_return {};
                if (path and path->IsReady())
                  break;
              }
            }
            if (not path or not path->IsReady())
              co_return {};
          }

          const TXOwner asker(OurKey(), txid);
          const TXOwner dest(Key_t{target}, txid);
          if (direct)
          {
            co_return co_await _pendingHopStatsLookups.NewTX(
                dest,
                asker,
                target,
                std::make_shared<HopStatsLookup>(asker, target, std::move(peer), this));
          }
          co_return co_await _pendingHopStatsLookups.NewTX(
              dest,
              asker,
              target,
              std::make_shared<RemoteHopStatsLookup>(
                  std::move(path), txid, target, std::move(peer), this));
        });
  }

  void
  Context::LookupRouterForPath(
      const RouterID& target, uint64_t txid, const llarp::PathID_t& path, const Key_t& askpeer)
  {
    const TXOwner peer(askpeer, ++ids);
    const TXOwner whoasked(OurKey(), txid);
    LaunchTX(
        _pendingRouterLookups,
        peer,
        whoasked,
        target,
        std::make_shared<RelayedRouterLookup>(path, txid, target, this));
  }

  void
  Context::LookupRouterRecursive(
      const RouterID& target, const Key_t& whoasked, uint64_t txid, const Key_t& askpeer)
  {
    const TXOwner asker(whoasked, txid);
    const TXOwner peer(askpeer, ++ids);
    LaunchTX(
        _pendingRouterLookups,
        peer,
        asker,
        target,
        std::make_shared<RecursiveRouterLookup>(asker, target, this));
  }

  llarp_time_t
  Context::Now() const
  {
    return router->Now();
  }

  std::unique_ptr<AbstractContext>
  makeContext()
  {
    return std::make_unique<Context>();
  }

}  // namespace llarp::dht
