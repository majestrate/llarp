#include <llarp/util/alloc.h>
#include <memory>
#include <llarp/router/router.hpp>

#include <llarp/config/config.hpp>
#include <llarp/config/key_manager.hpp>
#include <llarp/iwp/worker.hpp>
#include <llarp/router/route_poker.hpp>
#include <llarp/constants/proto.hpp>
#include <llarp/constants/files.hpp>
#include <llarp/constants/time.hpp>
#include <llarp/crypto/crypto.hpp>
#include <llarp/crypto/keyfile.hpp>
#include <llarp/dht/context.hpp>
#include <llarp/dht/node.hpp>
#include <llarp/service/endpoint.hpp>
#include <llarp/service/endpoint_path_builder.hpp>
#include <llarp/iwp/iwp.hpp>
#include <llarp/link/server.hpp>
#include <llarp/net/net.hpp>
#include <llarp/nodedb.hpp>
#include <llarp/serialize.hpp>
#include <stdexcept>
#include <llarp/util/buffer.hpp>
#include <llarp/util/logging.hpp>
#include <llarp/ev/ev.hpp>
#include <llarp/util/service_manager.hpp>

#include <cstdlib>
#include <iterator>
#include <unordered_map>
#include <utility>
#include <algorithm>
#if defined(ANDROID)
#include <unistd.h>
#endif

#if defined(WITH_SYSTEMD)
#include <systemd/sd-daemon.h>
#endif

#include <llarp/constants/platform.hpp>

static constexpr std::chrono::milliseconds ROUTER_TICK_INTERVAL = 250ms;

namespace llarp
{
  static auto logcat = log::Cat("router");

  Router::Router(EventLoop_ptr loop, std::shared_ptr<vpn::Platform> vpnPlatform)
      : _dht{llarp_dht_context_new(this)}
      , paths{this}
      , _loop{std::move(loop)}
      , m_TransitWorker{paths, m_LogicActor}
      , m_PathWorker{paths, m_LogicActor}
      , _vpnPlatform{std::move(vpnPlatform)}
      , m_PathBuildFailures{m_LogicActor}
      , _exitContext{this}
      , inbound_link_msg_parser{this}
      , _hiddenServiceContext{this}
      , m_RoutePoker{std::make_shared<RoutePoker>()}
      , _routerProfiling{m_LogicActor}
      , _outboundSessionMaker{m_LogicActor}
      , _rcLookupHandler{m_LogicActor, m_WorkerActor, _linkManager}
  {
    m_keyManager = std::make_shared<KeyManager>();
    _stopping.store(false);
    _running.store(false);
    _lastTick = llarp::time_now_ms();
    m_NextExploreAt = Clock_t::now();
    m_Pump = _loop->make_waker();
    _loop->spawn(RunPumpLoop());
  }

  std::shared_ptr<Config>
  AbstractRouter::GetConfig() const
  {
    return nullptr;
  }

  bool
  AbstractRouter::HasClientExit() const
  {
    return false;
  }

  RouterID
  AbstractRouter::PublicKey() const
  {
    return RouterID{pubkey()};
  }

  int
  AbstractRouter::OutboundUDPSocket() const
  {
    return -1;
  }

  Router::~Router()
  {
    if (m_Pump)
      m_Pump->Stop();
    if (m_Ticker)
      m_Ticker->stop();
    llarp_dht_context_free(_dht);
  }

  const std::unique_ptr<iwp::Worker>&
  Router::linkWorker() const
  {
    return m_LinkWorker;
  }

  const std::unique_ptr<iwp::Hasher>&
  Router::linkHasher()
  {
    return m_LinkHasher;
  }

  path::BuildLimiter&
  Router::pathBuildLimiter()
  {
    return m_PathBuildLimiter;
  }

  path::TransitWorker&
  Router::transitWorker()
  {
    return m_TransitWorker;
  }

  path::PathWorker&
  Router::pathWorker()
  {
    return m_PathWorker;
  }

  llarp_dht_context*
  Router::dht() const
  {
    return _dht;
  }

  const std::shared_ptr<NodeDB>&
  Router::nodedb() const
  {
    return _nodedb;
  }

  const path::PathContext&
  Router::pathContext() const
  {
    return paths;
  }

  path::PathContext&
  Router::pathContext()
  {
    return paths;
  }

  const RouterContact&
  Router::rc() const
  {
    return _rc;
  }

  exit::Context&
  Router::exitContext()
  {
    return _exitContext;
  }

  const std::shared_ptr<KeyManager>&
  Router::keyManager() const
  {
    return m_keyManager;
  }

  const SecretKey&
  Router::identity() const
  {
    return _identity;
  }

  const SecretKey&
  Router::encryption() const
  {
    return _encryption;
  }

  Profiling&
  Router::routerProfiling()
  {
    return _routerProfiling;
  }

  const EventLoop_ptr&
  Router::loop() const
  {
    return _loop;
  }

  runtime::Actor&
  Router::logicActor()
  {
    return m_LogicActor;
  }

  runtime::Actor&
  Router::outboundActor()
  {
    return _outboundMessageHandler.actor();
  }

  runtime::Actor&
  Router::workerActor()
  {
    return m_WorkerActor;
  }

  runtime::Actor&
  Router::diskActor()
  {
    return m_DiskActor;
  }

  vpn::Platform*
  Router::GetVPNPlatform() const
  {
    return _vpnPlatform.get();
  }

  service::Context&
  Router::hiddenServiceContext()
  {
    return _hiddenServiceContext;
  }

  const service::Context&
  Router::hiddenServiceContext() const
  {
    return _hiddenServiceContext;
  }

  bool
  Router::LooksAlive() const
  {
    const llarp_time_t now = Now();
    return now <= _lastTick || (now - _lastTick) <= llarp_time_t{30000};
  }

  const std::shared_ptr<RoutePoker>&
  Router::routePoker() const
  {
    return m_RoutePoker;
  }

  IOutboundMessageHandler&
  Router::outboundMessageHandler()
  {
    return _outboundMessageHandler;
  }

  IOutboundSessionMaker&
  Router::outboundSessionMaker()
  {
    return _outboundSessionMaker;
  }

  ILinkManager&
  Router::linkManager()
  {
    return _linkManager;
  }

  I_RCLookupHandler&
  Router::rcLookupHandler()
  {
    return _rcLookupHandler;
  }

  int
  Router::OutboundUDPSocket() const
  {
    return m_OutboundUDPSocket;
  }

  const byte_t*
  Router::pubkey() const
  {
    return seckey_topublic(_identity);
  }

  llarp_time_t
  Router::Now() const
  {
    return llarp::time_now_ms();
  }

  std::shared_ptr<Config>
  Router::GetConfig() const
  {
    return m_Config;
  }

  const RouterContact&
  Router::GetOurRC() const
  {
    return rc();
  }

  runtime::Task<bool>
  Router::HandleLinkMessage(std::shared_ptr<ILinkSession> session, std::span<const byte_t> data)
  {
    return HandleRecvLinkMessageBuffer(std::move(session), data);
  }

  runtime::Task<bool>
  Router::SignLinkBuffer(Signature& sig, std::span<const byte_t> buf)
  {
    auto& worker = workerActor();
    co_return co_await worker.invoke([this, &sig, &buf] { return Sign(sig, buf); });
  }

  void
  Router::OnPumpDone()
  {
    TriggerPump();
  }

  runtime::Task<void>
  Router::RunPumpLoop()
  {
    auto waker = m_Pump;
    while (waker && co_await waker->Wait())
    {
      if (_stopping)
        co_return;
      try
      {
        co_await PumpLL();
      }
      catch (const runtime::ActorNotRunning&)
      {
        co_return;
      }
      if (not _loop->running() or _stopping)
        co_return;
      co_await _loop->schedule();
      if (not _loop->inEventLoop() or not _loop->running() or _stopping)
        co_return;
    }
  }

  runtime::Task<void>
  Router::PumpLL()
  {
    log::trace(logcat, "Router::PumpLL() start");
    if (_stopping)
      co_return;
    log::debug(logcat, "PumpLL");
    co_await _hiddenServiceContext.Pump();
    if (_stopping)
      co_return;
    co_await _outboundMessageHandler.Pump();
    if (_stopping)
      co_return;
    co_await _linkManager.PumpLinks();
    log::trace(logcat, "Router::PumpLL() end");
  }

  runtime::Task<bool>
  Router::HandleRecvLinkMessageBuffer(
      std::shared_ptr<ILinkSession> session, std::span<const byte_t> buf)
  {
    co_return co_await m_LogicActor.invoke([this, &session, &buf]() -> runtime::Task<bool> {
      if (_stopping)
        co_return true;

      if (not session)
      {
        log::warning(logcat, "no link session");
        co_return false;
      }
      co_return co_await inbound_link_msg_parser.ProcessFrom(session.get(), buf);
    });
  }

  runtime::Task<void>
  Router::HandleLinkMessages(
      std::shared_ptr<ILinkSession> session, std::vector<ILinkSession::MessageSlice> msgs)
  {
    if (msgs.empty())
      co_return;
    if (not co_await m_LogicActor.invoke([this, &session] {
          if (_stopping)
            return false;
          if (not session)
          {
            log::warning(logcat, "no link session");
            return false;
          }
          return true;
        }))
      co_return;
    for (const auto& msg : msgs)
    {
      if (not co_await m_LogicActor.invoke([this, &session, &msg]() -> runtime::Task<bool> {
            if (_stopping)
              co_return false;
            co_await inbound_link_msg_parser.ProcessFrom(session.get(), msg.Span());
            co_return true;
          }))
        co_return;
    }
  }

  void
  Router::Freeze()
  {
    if (IsServiceNode())
      return;
    linkManager().ForEachOutboundLink([](const auto& link) {
      auto& linkActor = link->actor();
      linkActor.dispatch([link] { return link->CloseAllSessions(); });
    });
    linkManager().ForEachInboundLink([](const auto& link) {
      auto& linkActor = link->actor();
      linkActor.dispatch([link] { return link->CloseAllSessions(); });
    });
  }

  void
  Router::Thaw()
  {
    if (IsServiceNode())
      return;
    // close our outbound sessions on link layer
    linkManager().ForEachOutboundLink([](const auto& link) {
      auto& linkActor = link->actor();
      linkActor.dispatch([link] { return link->CloseAllAuthedSessions(); });
    });
    // thaw endpoints
    hiddenServiceContext().ForEachService([](const auto& name, const auto& ep) -> bool {
      log::info(logcat, "{} thawing...", name);
      ep->Thaw();
      return true;
    });
    log::info(logcat, "We are ready to go bruh...  probably");
  }

  runtime::Task<void>
  Router::PersistSessionUntil(const RouterID& remote, llarp_time_t until)
  {
    co_await _linkManager.PersistSessionUntil(remote, until);
  }

  void
  Router::GossipRCIfNeeded(const RouterContact rc)
  {
    /// if we are not a service node forget about gossip
    if (not IsServiceNode())
      return;
    m_LogicActor.dispatch([this, rc] { return _rcGossiper.GossipRC(rc); });
  }

  runtime::Task<std::optional<RouterID>>
  Router::GetRandomGoodRouter()
  {
    if (const auto maybe =
            co_await nodedb()->GetRandom([this](const auto& rc) -> runtime::Task<bool> {
              if (co_await routerProfiling().IsBadForPath(rc.pubkey))
                co_return false;
              co_return not co_await IsInvalidRelay(rc.pubkey);
            }))
      co_return maybe->pubkey;
    co_return std::nullopt;
  }

  void
  Router::TriggerPump()
  {
    if (_stopping)
      return;
    _hiddenServiceContext.TriggerPump();
    _outboundMessageHandler.TriggerPump();
    _linkManager.TriggerPumpLinks();
  }

  runtime::Task<SendStatus>
  Router::SendToOrQueue(const RouterID& remote, const LinkMessageView& msg)
  {
    return _outboundMessageHandler.QueueMessage(remote, msg);
  }

  runtime::Task<bool>
  Router::QueueToOrQueue(const RouterID& remote, const LinkMessageView& msg)
  {
    return _outboundMessageHandler.QueueMessageNoWait(remote, msg);
  }

  runtime::Task<bool>
  Router::QueueManyToOrQueue(const RouterID& remote, std::span<const LinkMessageView> msgs)
  {
    return _outboundMessageHandler.QueueMessagesNoWait(remote, msgs);
  }

  runtime::Task<std::vector<PeerInfo>>
  Router::GetPeers(bool randomize) const
  {
    return _linkManager.GetPeers(randomize);
  }

  void
  Router::try_connect(fs::path rcfile)
  {
    RouterContact remote;
    if (!remote.Read(rcfile.string().c_str()))
    {
      log::error(logcat, "failure to decode or verify of remote RC");
      return;
    }
    if (remote.Verify(Now()))
    {
      log::debug(logcat, "verified signature");
      m_LogicActor.dispatch([this, rc = std::move(remote)]() mutable -> runtime::Task<void> {
        (void)co_await _outboundSessionMaker.CreateSessionTo(std::move(rc));
      });
    }
    else
      log::error(logcat, "{} contains invalid RC", rcfile);
  }

  bool
  Router::EnsureIdentity()
  {
    _encryption = m_keyManager->encryptionKey;
    _identity = m_keyManager->identityKey;

    if (_identity.IsZero())
      return false;
    if (_encryption.IsZero())
      return false;

    return true;
  }

  bool
  Router::Configure(std::shared_ptr<Config> c, bool isSNode, std::shared_ptr<NodeDB> nodedb)
  {
    llarp::sys::service_manager->starting();

    m_Config = std::move(c);
    auto& conf = *m_Config;

    // set log level for runtime.
    log::set_log_level(conf.logging.m_logLevel);

    log::debug(logcat, "Configuring router");

    _nodedb = std::move(nodedb);

    m_isServiceNode = conf.router.m_isRelay;
    if (m_isServiceNode)
      log::info(logcat, "Running as a relay");

    log::debug(logcat, "Initializing key manager");
    if (not m_keyManager->initialize(conf, true, isSNode))
      throw std::runtime_error("KeyManager failed to initialize");

    log::debug(logcat, "Initializing from configuration");
    if (!FromConfig(conf))
      throw std::runtime_error("FromConfig() failed");

    log::debug(logcat, "Initializing identity");
    if (not EnsureIdentity())
      throw std::runtime_error("EnsureIdentity() failed");
    return true;
  }

  /// called in disk worker thread
  void
  Router::HandleSaveRC() const
  {
    std::string fname = our_rc_file.string();
    _rc.Write(fname.c_str());
  }

  bool
  Router::SaveRC()
  {
    log::debug(logcat, "verify RC signature");
    if (!_rc.Verify(Now()))
    {
      std::array<byte_t, MAX_RC_SIZE> tmp{};
      std::span<byte_t> storage{tmp};
      auto buf = storage;
      try
      {
        serialize::Encode(buf, rc());
        DumpBuffer(span_consumed(storage, buf));
      }
      catch (const std::exception& ex)
      {
        log::error(logcat, "failed to encode RC for dump: {}", ex.what());
      }
      log::error(logcat, "RC is invalid, not saving");
      return false;
    }
    if (m_isServiceNode)
    {
      auto& dbActor = _nodedb->actor();
      dbActor.dispatch([db = _nodedb, rc = _rc] { return db->Put(rc); });
    }
    _loop->spawn(WriteRCAsync(_rc, our_rc_file.string()));
    return true;
  }

  runtime::Task<void>
  Router::WriteRCAsync(RouterContact rc, std::string fname)
  {
    co_await ScheduleDiskIO();
    rc.Write(fname.c_str());
  }

  runtime::Task<void>
  Router::SaveProfilesAsync(fs::path path)
  {
    if (_stopping or not m_DiskActor.running())
      co_return;
    try
    {
      co_await routerProfiling().Save(path, m_DiskActor);
    }
    catch (const runtime::ActorNotRunning& e)
    {
      log::debug(logcat, "skipping profile save during shutdown: {}", e.what());
    }
  }

  bool
  Router::IsServiceNode() const
  {
    return m_isServiceNode;
  }

  runtime::Task<void>
  Router::PurgeUnreachableRouters(llarp_time_t now)
  {
    auto unreachable = co_await _outboundSessionMaker.TakeExpiredUnreachable(now);
    // Clients keep RCs they cannot currently reach; relays drop them from nodedb.
    if (not co_await m_LogicActor.invoke([this] { return IsServiceNode(); }))
      co_return;
    for (const auto& router : unreachable)
    {
      bool is_bootstrap = false;
      if (not co_await m_LogicActor.invoke([this, &is_bootstrap, &router] {
            is_bootstrap = IsBootstrapNode(router);
            return true;
          }))
        co_return;
      if (is_bootstrap)
        continue;

      if (co_await _linkManager.HasSessionTo(router))
      {
        if (not co_await m_LogicActor.invoke([this, &router]() -> runtime::Task<bool> {
              co_await _outboundSessionMaker.MarkReachable(router);
              co_return true;
            }))
          co_return;
        continue;
      }

      std::optional<RouterContact> maybeRC;
      if (not co_await m_LogicActor.invoke([this, &maybeRC, &router]() -> runtime::Task<bool> {
            maybeRC = co_await _nodedb->Get(router);
            co_return true;
          }))
        co_return;

      if (co_await _linkManager.HasSessionTo(router))
      {
        if (not co_await m_LogicActor.invoke([this, &router]() -> runtime::Task<bool> {
              co_await _outboundSessionMaker.MarkReachable(router);
              co_return true;
            }))
          co_return;
        continue;
      }

      if (not co_await m_LogicActor.invoke([this, &router]() -> runtime::Task<bool> {
            log::warning(
                logcat,
                "removing RC for {} after {} of failed connection attempts",
                router,
                ToString(ConnectReachabilityTracker::PurgeAge));
            co_await _nodedb->Remove(router);
            co_return true;
          }))
        co_return;

      // A reconnect can finish while the RC is being removed from disk.
      if (co_await _linkManager.HasSessionTo(router))
      {
        if (maybeRC)
        {
          if (not co_await m_LogicActor.invoke([this, &maybeRC]() -> runtime::Task<bool> {
                co_await _nodedb->Put(*maybeRC);
                co_return true;
              }))
            co_return;
        }
        if (not co_await m_LogicActor.invoke([this, &router]() -> runtime::Task<bool> {
              co_await _outboundSessionMaker.MarkReachable(router);
              co_return true;
            }))
          co_return;
        continue;
      }

      if (not co_await m_LogicActor.invoke([this, &router]() -> runtime::Task<bool> {
            co_await _linkManager.DeregisterPeer(router);
            co_return true;
          }))
        co_return;
      co_await m_LogicActor.invoke([this, &router]() -> runtime::Task<void> {
        co_await routerProfiling().ClearProfile(router);
      });
    }
  }

  runtime::Task<void>
  Router::RecordPathBuildFailure(std::span<const RouterID> hops, std::optional<RouterID> failedAt)
  {
    if (IsServiceNode())
      co_return;

    const auto invalid = co_await m_PathBuildFailures.RecordFailure(hops, failedAt, Now());
    co_await m_LogicActor.invoke([this, &invalid] {
      auto db = nodedb();
      for (const auto& relay : invalid)
      {
        if (IsBootstrapNode(relay))
          continue;
        log::warning(
            logcat,
            "removing relay {} as invalid after {} relays failed to build over it in {}",
            relay,
            path::PathBuildFailureTracker::DistinctRelayThreshold,
            ToString(path::PathBuildFailureTracker::Window));
        auto& dbActor = db->actor();
        dbActor.dispatch([db, relay] { return db->Remove(relay); });
      }
    });
  }

  runtime::Task<bool>
  Router::IsInvalidRelay(RouterID relay) const
  {
    if (IsServiceNode())
      co_return false;
    co_return co_await m_PathBuildFailures.IsInvalid(relay, Now());
  }

  runtime::Task<void>
  Router::QueryHopStats(RouterID target, std::optional<RouterID> peer)
  {
    auto records = co_await dht()->impl->LookupHopStats(target, std::move(peer));
    if (records.empty())
      co_return;
    const bool applied = co_await routerProfiling().ApplyRemoteHopStats(target, std::move(records));
    if (not applied)
      log::debug(logcat, "ignored hop stats reply from {}", target);
  }

  bool
  Router::TooFewPeers() const
  {
    constexpr int KnownPeerWarningThreshold = 5;
    return nodedb()->NumLoadedApprox() < KnownPeerWarningThreshold;
  }

  std::optional<std::string>
  Router::OxendErrorState() const
  {
    // If we're in the white or gray list then we *should* be establishing connections to other
    // routers, so if we have almost no peers then something is almost certainly wrong.
    if (LooksFunded() and TooFewPeers())
      return "too few peer connections; lokinet is not adequately connected to the network";
    return std::nullopt;
  }

  void
  Router::Close()
  {
    log::info(logcat, "closing");
    log::debug(logcat, "stopping mainloop");
    _loop->stop();
    // Stop worker and leaf actors before m_LogicActor so in-flight tasks that hop
    // back onto m_LogicActor can drain cleanly without throwing ActorNotRunning.
    if (m_LinkWorker)
      m_LinkWorker->Stop();
    if (m_LinkHasher)
      m_LinkHasher->stop();
    m_TransitWorker.Stop();
    m_PathWorker.Stop();
    m_WorkerActor.stop();
    m_DiskActor.stop();
    m_LogicActor.stop();
    _outboundMessageHandler.stopActor();
    m_LinkHasher.reset();
    m_LinkWorker.reset();

    _running.store(false);
  }

  void
  Router::TearDown()
  {
    StopLinks();
    Close();
  }

  runtime::Task<bool>
  Router::ParseRoutingMessageBuffer(
      std::span<const byte_t> buf,
      routing::IMessageHandler* h,
      const PathID_t& rxid,
      byte_t tunnel_flags)
  {
    return inbound_routing_msg_parser.ParseMessageBuffer(buf, h, rxid, this, tunnel_flags);
  }

  bool
  Router::LooksDecommissioned() const
  {
    return false;
  }

  bool
  Router::LooksFunded() const
  {
    return true;
  }

  bool
  Router::LooksRegistered() const
  {
    return true;
  }

  bool
  Router::ShouldTestOtherRouters() const
  {
    return IsServiceNode();
  }

  bool
  Router::SessionToRouterAllowed(const RouterID& router) const
  {
    return _rcLookupHandler.SessionIsAllowed(router);
  }

  bool
  Router::PathToRouterAllowed(const RouterID& router) const
  {
    if (LooksDecommissioned())
    {
      // we are decom'd don't allow any paths outbound at all
      return false;
    }
    return _rcLookupHandler.PathIsAllowed(router);
  }

  size_t
  Router::NumberOfConnectedRouters() const
  {
    return _linkManager.CachedConnectedRouters();
  }

  size_t
  Router::NumberOfConnectedClients() const
  {
    return _linkManager.CachedConnectedClients();
  }

  bool
  Router::UpdateOurRC(bool rotateKeys)
  {
    SecretKey nextOnionKey;
    RouterContact nextRC = _rc;
    if (rotateKeys)
    {
      CryptoManager::instance()->encryption_keygen(nextOnionKey);
      // TODO: use disk worker
      if (SaveKeyToFile(nextOnionKey, encryption_keyfile))
      {
        nextRC.enckey = seckey_topublic(nextOnionKey);
        _encryption = nextOnionKey;
      }
    }
    if (!nextRC.Sign(identity()))
      return false;
    if (!nextRC.Verify(time_now_ms(), false))
      return false;
    _rc = std::move(nextRC);
    if (rotateKeys)
    {
      // propagate RC by renegotiating sessions
      _linkManager.ForEachInboundLink([](const auto& link) {
        auto& linkActor = link->actor();
        linkActor.dispatch([link] { return link->RenegotiateAllSessions(); });
      });
      _linkManager.ForEachOutboundLink([](const auto& link) {
        auto& linkActor = link->actor();
        linkActor.dispatch([link] { return link->RenegotiateAllSessions(); });
      });
    }
    if (IsServiceNode())
      return SaveRC();
    return true;
  }

  bool
  Router::FromConfig(const Config& conf)
  {
    // Set netid before anything else
    log::debug(logcat, "Network ID set to {}", conf.router.m_netId);
    if (!conf.router.m_netId.empty() && conf.router.m_netId != llarp::DEFAULT_NETID)
    {
      const auto& netid = conf.router.m_netId;
      log::warning(
          logcat,
          "!!!! you have manually set netid to be '{}' which does not equal '{}' you will run as "
          "a different network, good luck and don't forget: something something MUH traffic shape "
          "correlation !!!!",
          netid,
          llarp::DEFAULT_NETID);
      NetID::DefaultValue() = NetID(reinterpret_cast<const byte_t*>(netid.c_str()));
      // reset netid in our rc
      _rc.netID = llarp::NetID();
    }

    // Router config
    _rc.SetNick(conf.router.m_nickname);
    _outboundSessionMaker.maxConnectedRouters = conf.router.m_maxConnectedRouters;
    _outboundSessionMaker.minConnectedRouters = conf.router.m_minConnectedRouters;

    encryption_keyfile = m_keyManager->m_encKeyPath;
    our_rc_file = m_keyManager->m_rcPath;
    transport_keyfile = m_keyManager->m_transportKeyPath;
    ident_keyfile = m_keyManager->m_idKeyPath;

    if (auto maybe_ip = conf.links.PublicAddress)
      _ourAddress = var::visit([](auto&& ip) { return SockAddr{ip}; }, *maybe_ip);
    else if (auto maybe_ip = conf.router.PublicIP)
      _ourAddress = var::visit([](auto&& ip) { return SockAddr{ip}; }, *maybe_ip);

    if (_ourAddress)
    {
      if (auto maybe_port = conf.links.PublicPort)
        _ourAddress->setPort(*maybe_port);
      else if (auto maybe_port = conf.router.PublicPort)
        _ourAddress->setPort(*maybe_port);
      else
        throw std::runtime_error{"public ip provided without public port"};
      log::debug(logcat, "Using {} for our public address", *_ourAddress);
    }
    else
      log::debug(logcat, "No explicit public address given; will auto-detect during link setup");

    RouterContact::BlockBogons = conf.router.m_blockBogons;

    auto& networkConfig = conf.network;

    /// build a set of  strictConnectPubkeys (
    std::unordered_set<RouterID> strictConnectPubkeys;
    if (not networkConfig.m_strictConnect.empty())
    {
      const auto& val = networkConfig.m_strictConnect;
      if (IsServiceNode())
        throw std::runtime_error("cannot use strict-connect option as service node");
      if (val.size() < 2)
        throw std::runtime_error(
            "Must specify more than one strict-connect router if using strict-connect");
      strictConnectPubkeys.insert(val.begin(), val.end());
      log::debug(logcat, "{} strict-connect routers configured", val.size());
    }

    std::vector<fs::path> configRouters = conf.connect.routers;
    configRouters.insert(
        configRouters.end(), conf.bootstrap.files.begin(), conf.bootstrap.files.end());

    // if our conf had no bootstrap files specified, try the default location of
    // <DATA_DIR>/bootstrap.signed. If this isn't present, leave a useful error message
    // TODO: use constant
    fs::path defaultBootstrapFile = conf.router.m_dataDir / "bootstrap.signed";
    if (configRouters.empty() and conf.bootstrap.routers.empty())
    {
      if (fs::exists(defaultBootstrapFile))
      {
        configRouters.push_back(defaultBootstrapFile);
      }
    }

    bootstrapRCList.clear();
    for (const auto& router : configRouters)
    {
      log::debug(logcat, "Loading bootstrap router list from {}", defaultBootstrapFile);
      bootstrapRCList.AddFromFile(router);
    }

    for (const auto& rc : conf.bootstrap.routers)
    {
      bootstrapRCList.emplace(rc);
    }

    // in case someone has an old bootstrap file and is trying to use a bootstrap
    // that no longer exists
    auto clearBadRCs = [this]() {
      for (auto it = bootstrapRCList.begin(); it != bootstrapRCList.end();)
      {
        if (it->IsObsoleteBootstrap())
          log::warning(logcat, "ignoring obsolete boostrap RC: {}", RouterID{it->pubkey});
        else if (not it->Verify(Now()))
          log::warning(logcat, "ignoring invalid bootstrap RC: {}", RouterID{it->pubkey});
        else
        {
          ++it;
          continue;
        }
        // we are in one of the above error cases that we warned about:
        it = bootstrapRCList.erase(it);
      }
    };

    clearBadRCs();

    if (bootstrapRCList.empty() and not conf.bootstrap.seednode)
    {
      auto fallbacks = llarp::load_bootstrap_fallbacks();
      if (auto itr = fallbacks.find(_rc.netID.ToString()); itr != fallbacks.end())
      {
        bootstrapRCList = itr->second;
        log::debug(logcat, "loaded {} default fallback bootstrap routers", bootstrapRCList.size());
        clearBadRCs();
      }
      if (bootstrapRCList.empty() and not conf.bootstrap.seednode)
      {
        // empty after trying fallback, if set
        log::error(
            logcat,
            "No bootstrap routers were loaded.  The default bootstrap file {} does not exist, and "
            "loading fallback bootstrap RCs failed.",
            defaultBootstrapFile);
        throw std::runtime_error("No bootstrap nodes available.");
      }
    }

    if (conf.bootstrap.seednode)
      log::info(logcat, "we are a seed node");
    else
      log::info(logcat, "Loaded {} bootstrap routers", bootstrapRCList.size());

    // profiling can load before actors start so Configure stays synchronous
    _profilesFile = conf.router.m_dataDir / "profiles.dat";
    if (conf.network.m_enableProfiling.value_or(false))
    {
      log::info(logcat, "router profiling enabled");
      routerProfiling().Enable();
      if (not fs::exists(_profilesFile))
      {
        log::info(logcat, "no profiles file at {} skipping", _profilesFile);
      }
      else
      {
        log::info(logcat, "loading router profiles from {}", _profilesFile);
        routerProfiling().LoadNow(_profilesFile);
      }
    }
    else
    {
      routerProfiling().Disable();
      log::info(logcat, "router profiling disabled");
    }

    // Init components after relevant config settings loaded
    _outboundMessageHandler.Init(this, &m_LogicActor);
    m_LogicActor.start("llarp-logic");
    m_WorkerActor.start("llarp-worker");
    m_DiskActor.start("llarp-disk");
    _outboundMessageHandler.startActor();
    _outboundSessionMaker.Init(
        this, &_linkManager, &_rcLookupHandler, &_routerProfiling, _loop, m_WorkerActor);
    _linkManager.Init(&_outboundSessionMaker);
    _rcLookupHandler.Init(
        _dht,
        _nodedb,
        &_hiddenServiceContext,
        strictConnectPubkeys,
        bootstrapRCList,
        m_isServiceNode);

    // inbound links
    InitInboundLinks();
    // outbound links
    InitOutboundLinks();

    // API config
    if (not IsServiceNode())
    {
      hiddenServiceContext().AddEndpoint(conf);
    }

    return true;
  }

  bool
  Router::CheckRenegotiateValid(RouterContact newrc, RouterContact oldrc)
  {
    return _rcLookupHandler.CheckRenegotiateValid(newrc, oldrc);
  }

  bool
  Router::IsBootstrapNode(const RouterID r) const
  {
    return std::ranges::count_if(
               bootstrapRCList, [r](const RouterContact& rc) -> bool { return rc.pubkey == r; })
        > 0;
  }

  bool
  Router::ShouldReportStats(llarp_time_t now) const
  {
    static constexpr auto ReportStatsInterval = 1h;
    return now - m_LastStatsReport > ReportStatsInterval;
  }

  runtime::Task<void>
  Router::ReportStats()
  {
    llarp_time_t now{};
    bool is_snode = false;
    std::shared_ptr<NodeDB> db;
    if (not co_await m_LogicActor.invoke([this, &now, &is_snode, &db] {
          now = Now();
          is_snode = IsServiceNode();
          db = nodedb();
          return true;
        }))
      co_return;
    const auto routers = co_await _linkManager.NumberOfConnectedRouters();
    const auto clients = is_snode ? co_await _linkManager.NumberOfConnectedClients() : 0;
    const auto loaded = co_await db->NumLoaded();
    co_await m_LogicActor.invoke([this, &loaded, &routers, &is_snode, &clients, &now] {
      log::info(logcat, "{} RCs loaded", loaded);
      log::info(logcat, "{} bootstrap peers", bootstrapRCList.size());
      log::info(logcat, "{} router connections", routers);
      if (is_snode)
      {
        log::info(logcat, "{} client connections", clients);
        log::info(logcat, "{} since we last updated our RC", ToString(_rc.Age(now)));
        log::info(logcat, "{} until our RC expires", ToString(_rc.TimeUntilExpires(now)));
      }
      if (m_LastStatsReport > 0s)
        log::info(logcat, "{} last reported stats", ToString(now - m_LastStatsReport));
      m_LastStatsReport = now;
    });
  }

  std::string
  Router::status_line()
  {
    std::string status;
    auto out = std::back_inserter(status);
    fmt::format_to(out, "v{}", fmt::join(llarp::VERSION, "."));
    if (IsServiceNode())
    {
      fmt::format_to(
          out,
          " snode | known/svc/clients: {}/{}/{}",
          nodedb()->NumLoadedApprox(),
          NumberOfConnectedRouters(),
          NumberOfConnectedClients());
      fmt::format_to(out, " | {} active paths ", pathContext().CurrentTransitPaths());
      auto maybe_last = _rcGossiper.LastGossipAt();
      fmt::format_to(
          out,
          " | gossip: (next/last) {} / {}",
          short_time_from_now(_rcGossiper.NextGossipAt()),
          maybe_last ? short_time_from_now(*maybe_last) : "never");
    }
    else
    {
      fmt::format_to(
          out,
          " client | known/connected: {}/{}",
          nodedb()->NumLoadedApprox(),
          NumberOfConnectedRouters());

      if (auto ep = hiddenServiceContext().GetDefault())
      {
        fmt::format_to(
            out,
            " | paths/endpoints {}/{}",
            pathContext().CurrentOwnedPaths(),
            ep->UniqueEndpoints());

        if (auto success_rate = ep->Paths().CurrentBuildStats().SuccessRatio(); success_rate < 0.5)
        {
          fmt::format_to(
              out, " [ !!! Low Build Success Rate ({:.1f}%) !!! ]", (100.0 * success_rate));
        }
      };
    }
    return status;
  }

  runtime::Task<void>
  Router::Tick()
  {
    llarp_time_t now{};
    if (not co_await m_LogicActor.invoke([this, &now] {
          if (_stopping)
            return false;
          // log::debug(logcat, "tick router");
          now = Now();
          if (const auto delta = now - _lastTick;
              _lastTick != 0s and delta > TimeskipDetectedDuration)
          {
            // we detected a time skip into the futre, thaw the network
            log::warning(
                logcat, "Timeskip of {} detected. Resetting network state", ToString(delta));
            Thaw();
          }

          llarp::sys::service_manager->report_periodic_stats();

          m_PathBuildLimiter.Decay(now);
          return true;
        }))
      co_return;

    co_await m_PathBuildFailures.Decay(now);

    co_await routerProfiling().Tick(now);
    bool should_report = false;
    if (not co_await m_LogicActor.invoke([this, &should_report, &now] {
          should_report = ShouldReportStats(now);
          return true;
        }))
      co_return;

    if (should_report)
    {
      co_await ReportStats();
    }

    if (not co_await m_LogicActor.invoke([this, &now] {
          _rcGossiper.Decay(now);
          return true;
        }))
      co_return;

    co_await _rcLookupHandler.PeriodicUpdate(now);

    bool isSvcNode = false;
    bool decom = false;
    std::shared_ptr<NodeDB> db;
    if (not co_await m_LogicActor.invoke([this, &isSvcNode, &decom, &now, &db] {
          if (_stopping)
            return false;
          isSvcNode = IsServiceNode();
          decom = LooksDecommissioned();
          bool shouldGossip = isSvcNode and _rcLookupHandler.SessionIsAllowed(PublicKey());

          if (isSvcNode
              and (_rc.ExpiresSoon(now, std::chrono::milliseconds(randint() % 10000)) or (now - _rc.last_updated) > rcRegenInterval))
          {
            log::info(logcat, "regenerating RC");
            if (UpdateOurRC())
            {
              // our rc changed so we should gossip it
              shouldGossip = true;
              // remove our replay entry so it goes out
              _rcGossiper.Forget(PublicKey());
            }
            else
              log::error(logcat, "failed to update our RC");
          }
          if (shouldGossip)
          {
            GossipRCIfNeeded(_rc);
          }
          db = nodedb();
          return true;
        }))
      co_return;
    // remove RCs for nodes that are no longer allowed by network policy
    co_await db->RemoveIf([&](const RouterContact& rc) -> bool {
      // don't purge bootstrap nodes from nodedb
      if (IsBootstrapNode(rc.pubkey))
      {
        log::trace(logcat, "Not removing {}: is bootstrap node", rc.pubkey);
        return false;
      }
      // if for some reason we stored an RC that isn't a valid router
      // purge this entry
      if (not rc.IsPublicRouter())
      {
        log::debug(logcat, "Removing {}: not a valid router", rc.pubkey);
        return true;
      }
      /// clear out a fully expired RC
      if (rc.IsExpired(now))
      {
        log::debug(logcat, "Removing {}: RC is expired", rc.pubkey);
        return true;
      }
      if (not isSvcNode)
      {
        log::trace(logcat, "Not removing {}: we are a client and it looks fine", rc.pubkey);
        return false;
      }
      return false;
    });

    // find all deregistered relays
    std::unordered_set<PubKey> closePeers;
    {
      auto peers = co_await _linkManager.GetPeers(false);
      if (not co_await m_LogicActor.invoke([this, &peers, &closePeers] {
            if (_stopping)
              return false;
            for (const auto& peer : peers)
            {
              if (peer.isRelay and not _rcLookupHandler.SessionIsAllowed(peer.pubkey))
              {
                closePeers.emplace(peer.pubkey);
              }
            }
            return true;
          }))
        co_return;
    }

    // mark peers as de-registered
    for (auto& peer : closePeers)
      co_await _linkManager.DeregisterPeer(std::move(peer));

    co_await _linkManager.CheckPersistingSessions(now);

    size_t connected = co_await _linkManager.NumberOfConnectedRouters();
    if (isSvcNode)
    {
      (void)co_await _linkManager.NumberOfConnectedClients();
    }
    else
    {
      connected += co_await _linkManager.NumberOfPendingConnections();
    }

    bool should_explore = false;
    int interval = 0;
    TimePoint_t timepoint_now{};
    if (not co_await m_LogicActor.invoke(
            [this, &interval, &isSvcNode, &timepoint_now, &should_explore, &decom] {
              if (_stopping)
                return false;
              interval = isSvcNode ? 5 : 2;
              timepoint_now = Clock_t::now();
              should_explore = timepoint_now >= m_NextExploreAt and not decom;
              return true;
            }))
      co_return;
    if (should_explore)
    {
      co_await _rcLookupHandler.ExploreNetwork();
      if (not co_await m_LogicActor.invoke([this, &timepoint_now, &interval] {
            m_NextExploreAt = timepoint_now + std::chrono::seconds(interval);
            return true;
          }))
        co_return;
    }

    bool connect_all_relays = false;
    int connect_random_count = 0;
    if (not co_await m_LogicActor.invoke(
            [this, &isSvcNode, &decom, &connect_all_relays, &connected, &connect_random_count] {
              if (_stopping)
                return false;
              size_t connectToNum = _outboundSessionMaker.minConnectedRouters;
              const auto strictConnect = _rcLookupHandler.NumberOfStrictConnectRouters();
              if (strictConnect > 0 && connectToNum > strictConnect)
              {
                connectToNum = strictConnect;
              }

              // Relays attempt a full mesh with every known relay. Clients keep a small
              // set of random router connections.
              if (isSvcNode)
              {
                if (LooksFunded() and not decom)
                  connect_all_relays = true;
              }
              else if (connected < connectToNum)
              {
                size_t dlt = connectToNum - connected;
                log::debug(logcat, "connecting to {} random routers to keep alive", dlt);
                connect_random_count = static_cast<int>(dlt);
              }
              return true;
            }))
      co_return;

    if (connect_all_relays)
      co_await _outboundSessionMaker.ConnectToAllRelays();
    else if (connect_random_count > 0)
      co_await _outboundSessionMaker.ConnectToRandomRouters(connect_random_count);

    co_await _hiddenServiceContext.Tick(now);
    if (not co_await m_LogicActor.invoke([this] { return not _stopping; }))
      co_return;
    co_await _exitContext.Tick(now);
    if (not co_await m_LogicActor.invoke([this, &now] {
          if (_stopping)
            return false;
          // save profiles
          if (m_Config->network.m_saveProfiles and routerProfiling().BeginSave(now))
          {
            _loop->spawn(SaveProfilesAsync(_profilesFile));
          }
          return true;
        }))
      co_return;

    co_await _nodedb->Tick(now);
    if (not co_await m_LogicActor.invoke([this] { return not _stopping; }))
      co_return;

    co_await PurgeUnreachableRouters(now);
    if (not co_await m_LogicActor.invoke([this] { return not _stopping; }))
      co_return;

    // get connected peers
    auto currentPeers = co_await _linkManager.GetPeers(false);
    if (not co_await m_LogicActor.invoke([this, &currentPeers] {
          if (_stopping)
            return false;
          std::set<dht::Key_t> peersWeHave;
          for (const auto& peer : currentPeers)
          {
            if (peer.established)
              peersWeHave.emplace(peer.pubkey);
          }
          // remove any nodes we don't have connections to
          _dht->impl->Nodes()->RemoveIf(
              [&peersWeHave](const dht::Key_t& k) -> bool { return peersWeHave.count(k) == 0; });
          return true;
        }))
      co_return;
    // expire paths
    co_await paths.ExpirePaths(now);
    // update tick timestamp
    _lastTick = llarp::time_now_ms();
  }

  bool
  Router::Sign(Signature& sig, std::span<const byte_t> buf) const
  {
    return CryptoManager::instance()->sign(sig, identity(), buf);
  }

  runtime::Task<void>
  Router::SessionClosed(RouterID remote)
  {
    dht::Key_t k(remote);
    dht()->impl->Nodes()->DelNode(k);

    log::info(logcat, "Session to {} fully closed", remote);
    if (IsServiceNode())
      co_return;
    if (const auto maybe = co_await nodedb()->Get(remote); maybe.has_value())
    {
      co_await m_LogicActor.invoke([this, &maybe] {
        for (const auto& addr : maybe->addrs)
          m_RoutePoker->DelRoute(addr.IPv4());
      });
    }
  }

  void
  Router::ConnectionTimedOut(ILinkSession* session)
  {
    _outboundSessionMaker.OnConnectTimeout(session);
  }

  void
  Router::ModifyOurRC(std::function<std::optional<RouterContact>(RouterContact)> modify)
  {
    if (auto maybe = modify(rc()))
    {
      _rc = *maybe;
      UpdateOurRC();
      m_LogicActor.dispatch([this, r = rc()] { return _rcGossiper.GossipRC(r); });
    }
  }

  bool
  Router::ConnectionEstablished(ILinkSession* session, bool)
  {
    RouterID id{session->GetPubKey()};
    return _outboundSessionMaker.OnSessionEstablished(session);
  }

  runtime::Task<std::optional<RouterContact>>
  Router::GetRandomConnectedRouter() const
  {
    return _linkManager.GetRandomConnectedRouter();
  }

  void
  Router::HandleDHTLookupForExplore(RouterID /*remote*/, const std::vector<RouterContact>& results)
  {
    for (const auto& rc : results)
    {
      m_LogicActor.dispatch([this, rc] { return _rcLookupHandler.CheckRC(rc); });
    }
  }

  runtime::Task<std::vector<RouterContact>>
  Router::LookupRouter(RouterID remote)
  {
    auto outcome = co_await _rcLookupHandler.GetRC(remote);
    std::vector<RouterContact> routers;
    if (outcome.result == RCRequestResult::Success && outcome.rc)
    {
      routers.push_back(*outcome.rc);
    }
    co_return routers;
  }

  bool
  Router::Run()
  {
    if (_running || _stopping)
      return false;

    // set public signing key
    _rc.pubkey = seckey_topublic(identity());
    // set router version if service node
    if (IsServiceNode())
    {
      _rc.routerVersion = RouterVersion(llarp::VERSION, llarp::constants::proto_version);
    }

    _linkManager.ForEachInboundLink([&](LinkLayer_ptr link) {
      AddressInfo ai;
      if (link->GetOurAddressInfo(ai))
      {
        // override ip and port as needed
        if (_ourAddress)
        {
          const auto ai_ip = ai.IP();
          const auto override_ip = _ourAddress->getIP();

          auto ai_ip_str = var::visit([](auto&& ip) { return ip.ToString(); }, ai_ip);
          auto override_ip_str = var::visit([](auto&& ip) { return ip.ToString(); }, override_ip);

          if ((not Net().IsBogonIP(ai_ip)) and (not Net().IsBogonIP(override_ip))
              and ai_ip != override_ip)
            throw std::runtime_error{fmt::format(
                "Lokinet is bound to public IP '{}', but public-ip is set to '{}'. Either fix the "
                "[router]:public-ip setting or set a bind address in the [bind] section of the "
                "config.",
                ai_ip_str,
                override_ip_str)};
          ai.fromSockAddr(*_ourAddress);
        }
        if (RouterContact::BlockBogons && Net().IsBogon(ai.ip))
          throw std::runtime_error{var::visit(
              [](auto&& ip) {
                return "cannot use " + ip.ToString()
                    + " as a public ip as it is in a non routable ip range";
              },
              ai.IP())};
        log::info(logcat, "adding address: {}", ai);
        _rc.addrs.push_back(ai);
      }
    });

    if (IsServiceNode() and not _rc.IsPublicRouter())
    {
      log::error(logcat, "we are configured as relay but have no reachable addresses");
      return false;
    }

    // set public encryption key
    _rc.enckey = seckey_topublic(encryption());

    log::info(logcat, "Signing rc...");
    if (!_rc.Sign(identity()))
    {
      log::error(logcat, "failed to sign rc");
      return false;
    }

    if (IsServiceNode())
    {
      if (!SaveRC())
      {
        log::error(logcat, "failed to save RC");
        return false;
      }
    }
    {
      size_t num_threads = m_Config->router.m_workerThreads;
      if (num_threads <= 0)
        num_threads = std::thread::hardware_concurrency();
      if (num_threads > 128)
        num_threads = 128;
      if (IsServiceNode())
        m_TransitWorker.Start(num_threads, num_threads);
      else
        m_PathWorker.Start(num_threads, num_threads);

      if (m_LinkWorker)
        m_LinkWorker->Start(num_threads);
    }

    _outboundSessionMaker.SetOurRouter(PublicKey());
    if (!_linkManager.StartLinks())
    {
      log::warning(logcat, "One or more links failed to start.");
      return false;
    }

    if (IsServiceNode())
    {
      // initialize as service node
      if (!InitServiceNode())
      {
        log::error(logcat, "Failed to initialize service node");
        return false;
      }
      const RouterID us{PublicKey()};
      log::info(logcat, "initalized service node: {}", us);
      // init gossiper here
      _rcGossiper.Init(&_linkManager, us, this);
      // relays record pair stats so clients can query hop health
      routerProfiling().Enable();
    }
    else
    {
      // we are a client
      // regenerate keys and resign rc before everything else
      CryptoManager::instance()->identity_keygen(_identity);
      CryptoManager::instance()->encryption_keygen(_encryption);
      _rc.pubkey = seckey_topublic(identity());
      _rc.enckey = seckey_topublic(encryption());
      if (!_rc.Sign(identity()))
      {
        log::error(logcat, "failed to regenerate keys and sign RC");
        return false;
      }
    }
    log::info(logcat, "starting hidden service context...");
    if (!hiddenServiceContext().StartAll())
    {
      log::error(logcat, "Failed to start hidden service context");
      return false;
    }

    llarp_dht_context_start(dht(), pubkey());

    _running.store(true);
    _startedAt = Now();
    m_LogicActor.dispatch([this] { return StartLogicLoop(); });
    _loop->spawn(RunTickLoop());
    m_RoutePoker->Start(this);
    m_Ticker = _loop->make_ticker();
    _loop->spawn(RunTickerLoop());
    return _running;
  }

  runtime::Task<void>
  Router::StartLogicLoop()
  {
    auto keepalive = weak_from_this().lock();
    if (not keepalive)
      co_return;
    log::info(logcat, "Loading nodedb from disk...");

    co_await _nodedb->LoadFromDisk();
    for (const auto& rc : bootstrapRCList)
      co_await _nodedb->Put(rc);
    const auto loaded = co_await _nodedb->NumLoaded();

    co_await m_LogicActor.invoke([this, loaded] {
      for (const auto& rc : bootstrapRCList)
      {
        _dht->impl->Nodes()->PutNode(rc);
        log::info(logcat, "added bootstrap node {}", RouterID{rc.pubkey});
      }
      log::info(logcat, "have {} routers", loaded);
      llarp::sys::service_manager->ready();
    });
  }

  runtime::Task<void>
  Router::RunTickLoop()
  {
    auto weak = weak_from_this();
    auto repeater = _loop->make_repeater();
    repeater->start(ROUTER_TICK_INTERVAL);
    while (co_await repeater->Wait())
    {
      auto keepalive = weak.lock();
      if (not keepalive or _stopping or not m_LogicActor.running())
        co_return;
      try
      {
        co_await Tick();
      }
      catch (const runtime::ActorNotRunning&)
      {
        co_return;
      }
      if (not _loop->running() or _stopping)
        co_return;
      co_await _loop->schedule();
      if (not _loop->inEventLoop() or not _loop->running() or _stopping)
        co_return;
    }
  }

  runtime::Task<void>
  Router::RunReachabilityLoop()
  {
    auto weak = weak_from_this();
    auto repeater = _loop->make_repeater();
    repeater->start(consensus::REACHABILITY_TESTING_TIMER_INTERVAL);
    while (co_await repeater->Wait())
    {
      auto keepalive = weak.lock();
      if (not keepalive or _stopping or not m_LogicActor.running())
        co_return;
      try
      {
        if (not co_await m_LogicActor.invoke([this] {
              // dont run tests if we are not running or we are stopping
              if (not _running or _stopping)
                return true;
              // dont run tests if we think we should not test other routers
              // this occurs when we are deregistered or do not have the service node list
              // yet when we expect to have one.
              if (not ShouldTestOtherRouters())
                return true;
              auto tests = m_routerTesting.get_failing();
              if (auto maybe = m_routerTesting.next_random(this))
              {
                tests.emplace_back(*maybe, 0);
              }
              for (const auto& [router, fails] : tests)
              {
                if (not SessionToRouterAllowed(router))
                {
                  log::debug(
                      logcat,
                      "{} is no longer a registered service node so we remove it from the "
                      "testing list",
                      router);
                  m_routerTesting.remove_node_from_failing(router);
                  continue;
                }
                log::debug(logcat, "Establishing session to {} for SN testing", router);
                // try to make a session to this random router
                // this will do a dht lookup if needed
                m_LogicActor.dispatch(
                    [this, router, fails] { return TestReachability(router, fails); });
              }
              return true;
            }))
          co_return;
      }
      catch (const runtime::ActorNotRunning&)
      {
        co_return;
      }
      if (not _loop->running() or _stopping)
        co_return;
      co_await _loop->schedule();
      if (not _loop->inEventLoop() or not _loop->running() or _stopping)
        co_return;
    }
  }

  runtime::Task<void>
  Router::RunTickerLoop()
  {
    auto ticker = m_Ticker;
    while (ticker && co_await ticker->Wait())
    {
      if (_stopping)
        co_return;
      try
      {
        co_await PumpLL();
      }
      catch (const runtime::ActorNotRunning&)
      {
        co_return;
      }
      if (not _loop->running() or _stopping)
        co_return;
      co_await _loop->schedule();
      if (not _loop->inEventLoop() or not _loop->running() or _stopping)
        co_return;
    }
  }

  bool
  Router::IsRunning() const
  {
    return _running;
  }

  llarp_time_t
  Router::Uptime() const
  {
    const llarp_time_t _now = Now();
    if (_startedAt > 0s && _now > _startedAt)
      return _now - _startedAt;
    return 0s;
  }

  void
  Router::AfterStopLinks()
  {
    llarp::sys::service_manager->stopping();
    Close();
  }

  runtime::Task<void>
  Router::AfterStopIssued()
  {
    llarp::sys::service_manager->stopping();
    log::debug(logcat, "stopping links");
    StopLinks();
    log::debug(logcat, "saving nodedb to disk");
    co_await nodedb()->SaveToDisk();
    if (not m_LogicActor.running())
      co_return;
    try
    {
      if (not co_await m_LogicActor.invoke([] { return true; }))
        co_return;
    }
    catch (const runtime::ActorNotRunning&)
    {
      co_return;
    }
  }

  runtime::Task<void>
  Router::StopAsync()
  {
    co_await _linkManager.PumpLinks();
    co_await _loop->sleep(200ms, m_LogicActor);
    if (not m_LogicActor.on_actor())
      co_return;
    co_await AfterStopIssued();
    co_await _loop->sleep(200ms, m_LogicActor);
    if (not _loop->running())
      co_return;
    co_await _loop->schedule();
    if (not _loop->inEventLoop())
      co_return;
    AfterStopLinks();
  }

  void
  Router::StopLinks()
  {
    if (m_LinkWorker)
      m_LinkWorker->Stop();
    _linkManager.Stop();
  }

  void
  Router::Die()
  {
    if (!_running)
      return;
    if (_stopping)
      return;

    _stopping.store(true);

    log::warning(logcat, "stopping router hard");
    llarp::sys::service_manager->stopping();
    hiddenServiceContext().StopAll();
    _exitContext.Stop();
    StopLinks();
    Close();
  }

  void
  Router::Stop()
  {
    if (!_running)
    {
      log::debug(logcat, "Stop called, but not running");
      return;
    }
    if (_stopping)
    {
      log::debug(logcat, "Stop called, but already stopping");
      return;
    }

    _stopping.store(true);
    log::info(logcat, "stopping");
    llarp::sys::service_manager->stopping();
    log::debug(logcat, "stopping hidden service context");
    hiddenServiceContext().StopAll();
    llarp::sys::service_manager->stopping();
    log::debug(logcat, "stopping exit context");
    _exitContext.Stop();
    llarp::sys::service_manager->stopping();
    log::debug(logcat, "final upstream pump");
    llarp::sys::service_manager->stopping();
    log::debug(logcat, "final links pump");
    _loop->spawn(StopAsync());
  }

  runtime::Task<bool>
  Router::HasSessionTo(RouterID remote) const
  {
    return _linkManager.HasSessionTo(remote);
  }

  std::string
  Router::ShortName() const
  {
    return RouterID(pubkey()).ToString().substr(0, 8);
  }

  uint32_t
  Router::NextPathBuildNumber()
  {
    return path_build_count++;
  }

  runtime::Task<void>
  Router::ConnectToRandomRouters(int _want)
  {
    bool is_snode = false;
    if (not co_await m_LogicActor.invoke([this, &is_snode] {
          is_snode = IsServiceNode();
          return true;
        }))
      co_return;
    const size_t want = _want;
    auto connected = co_await _linkManager.NumberOfConnectedRouters();
    if (not is_snode)
    {
      connected += co_await _linkManager.NumberOfPendingConnections();
    }
    if (not co_await m_LogicActor.invoke(
            [this, &connected, &want] { return not(_stopping or connected >= want); }))
      co_return;
    co_await _outboundSessionMaker.ConnectToRandomRouters(static_cast<int>(want));
  }

  bool
  Router::InitServiceNode()
  {
    log::info(logcat, "accepting transit traffic");
    paths.AllowTransit();
    llarp_dht_allow_transit(dht());
    _exitContext.AddExitEndpoint("default", m_Config->network, m_Config->dns);
    return true;
  }

  bool
  Router::TryConnectAsync(RouterContact rc, uint16_t tries)
  {
    (void)tries;

    if (rc.pubkey == PublicKey())
    {
      return false;
    }

    if (not _rcLookupHandler.SessionIsAllowed(rc.pubkey))
    {
      return false;
    }

    m_LogicActor.dispatch([this, rc = std::move(rc)]() mutable -> runtime::Task<void> {
      (void)co_await _outboundSessionMaker.CreateSessionTo(std::move(rc));
    });

    return true;
  }

  runtime::Task<void>
  Router::ScheduleWork()
  {
    return _loop->schedule_work();
  }

  runtime::Task<void>
  Router::ScheduleDiskIO()
  {
    return _loop->schedule_slow_work();
  }

  bool
  Router::HasClientExit() const
  {
    if (IsServiceNode())
      return false;
    const auto ep = hiddenServiceContext().GetDefault();
    return ep and ep->HasExit();
  }

  std::optional<std::variant<nuint32_t, nuint128_t>>
  Router::OurPublicIP() const
  {
    if (_ourAddress)
      return _ourAddress->getIP();
    std::optional<std::variant<nuint32_t, nuint128_t>> found;
    _linkManager.ForEachInboundLink([&found](const auto& link) {
      if (found)
        return;
      AddressInfo ai;
      if (link->GetOurAddressInfo(ai))
        found = ai.IP();
    });
    return found;
  }

  runtime::Task<void>
  Router::OnBeforeConnect(RouterContact rc)
  {
    co_await m_LogicActor.invoke([this, &rc] {
      if (_stopping or IsServiceNode())
        return;
      for (const auto& addr : rc.addrs)
        m_RoutePoker->AddRoute(addr.IPv4());
    });
  }

  runtime::Task<void>
  Router::OnSessionEstablished(std::shared_ptr<ILinkSession> session, bool inbound)
  {
    RouterContact remote_rc;
    if (not co_await m_LogicActor.invoke([this, &session, &inbound, &remote_rc] {
          if (_stopping or not session)
            return false;
          if (inbound)
            remote_rc = session->GetRemoteRC();
          return true;
        }))
      co_return;
    if (inbound and not co_await _rcLookupHandler.CheckRC(remote_rc))
    {
      if (auto* link = session->GetLinkLayer())
        co_await link->CloseSessionTo(RouterID{session->GetPubKey()});
      co_return;
    }
    bool should_close = false;
    if (not co_await m_LogicActor.invoke([this, &session, &inbound, &should_close] {
          if (not ConnectionEstablished(session.get(), inbound))
            should_close = true;
          else
            _outboundMessageHandler.InvalidateSessionCache(RouterID{session->GetPubKey()});
          return true;
        }))
      co_return;
    if (should_close)
    {
      if (auto* link = session->GetLinkLayer())
        co_await link->CloseSessionTo(RouterID{session->GetPubKey()});
    }
  }

  runtime::Task<void>
  Router::OnSessionRenegotiate(RouterContact newrc, RouterContact oldrc)
  {
    std::vector<LinkLayer_ptr> links;
    if (not co_await m_LogicActor.invoke([this, &newrc, &oldrc, &links] {
          if (_stopping or CheckRenegotiateValid(newrc, oldrc))
            return false;
          _linkManager.ForEachInboundLink([&links](const auto& link) { links.push_back(link); });
          _linkManager.ForEachOutboundLink([&links](const auto& link) { links.push_back(link); });
          return true;
        }))
      co_return;
    const RouterID rid{oldrc.pubkey};
    for (const auto& link : links)
      co_await link->CloseSessionTo(rid);
  }

  runtime::Task<void>
  Router::OnConnectionTimedOut(std::shared_ptr<ILinkSession> session)
  {
    co_await m_LogicActor.invoke([this, &session] {
      if (_stopping or not session)
        return;
      ConnectionTimedOut(session.get());
    });
  }

  runtime::Task<void>
  Router::OnSessionClosed(RouterID remote)
  {
    if (not co_await m_LogicActor.invoke([this, &remote] {
          if (_stopping)
            return false;
          _outboundMessageHandler.InvalidateSessionCache(remote);
          return true;
        }))
      co_return;
    co_await SessionClosed(remote);
  }

  runtime::Task<void>
  Router::TestReachability(RouterID router, int previous_fails)
  {
    const auto result = co_await _outboundSessionMaker.CreateSessionTo(router);
    co_await m_LogicActor.invoke([this, &result, &router, &previous_fails] {
      if (_stopping)
        return;
      if (result != SessionResult::Establish)
      {
        // failed connection mark it as so
        m_routerTesting.add_failing_node(router, previous_fails);
        log::info(
            logcat,
            "FAILED SN connection test to {} ({} consecutive failures) result={}",
            router,
            previous_fails + 1,
            result);
      }
      else
      {
        m_routerTesting.remove_node_from_failing(router);
        if (previous_fails > 0)
        {
          log::info(
              logcat,
              "Successful SN connection test to {} after {} failures",
              router,
              previous_fails);
        }
        else
        {
          log::debug(logcat, "Successful SN connection test to {}", router);
        }
      }
    });
  }

  void
  Router::InitInboundLinks()
  {
    auto addrs = m_Config->links.InboundListenAddrs;
    if (m_isServiceNode and addrs.empty())
    {
      log::info(logcat, "Inferring Public Address");

      auto maybe_port = m_Config->links.PublicPort;
      if (m_Config->router.PublicPort and not maybe_port)
        maybe_port = m_Config->router.PublicPort;
      if (not maybe_port)
        maybe_port = net::port_t::from_host(constants::DefaultInboundIWPPort);

      if (auto maybe_addr = Net().MaybeInferPublicAddr(*maybe_port))
      {
        log::info(logcat, "Public Address looks to be {}", *maybe_addr);
        addrs.emplace_back(std::move(*maybe_addr));
      }
    }
    if (m_isServiceNode and addrs.empty())
      throw std::runtime_error{"we are a service node and we have no inbound links configured"};

    // create inbound links, if we are a service node
    for (auto bind_addr : addrs)
    {
      if (bind_addr.getPort() == 0)
        throw std::invalid_argument{"inbound link cannot use port 0"};

      auto server = iwp::NewInboundLink(m_keyManager, loop(), *this, m_WorkerActor);

      server->Bind(this, bind_addr);
      _linkManager.AddLink(std::move(server), true);
      if (m_LinkWorker == nullptr)
        m_LinkWorker = std::make_unique<iwp::Worker>();
      if (m_LinkHasher == nullptr)
        m_LinkHasher = std::make_unique<iwp::Hasher>(_loop);
    }
  }

  void
  Router::InitOutboundLinks()
  {
    auto addrs = m_Config->links.OutboundLinks;
    if (addrs.empty())
      addrs.emplace_back(Net().Wildcard());

    for (auto& bind_addr : addrs)
    {
      auto link = iwp::NewOutboundLink(m_keyManager, loop(), *this, m_WorkerActor);

      const auto& net = Net();

      // If outbound is set to wildcard and we have just one inbound, then bind to the inbound IP;
      // if you have more than one inbound you have to be explicit about your outbound.
      if (net.IsWildcardAddress(bind_addr.getIP()))
      {
        bool multiple = false;
        _linkManager.ForEachInboundLink([&bind_addr, &multiple](const auto& link) {
          if (multiple)
            throw std::runtime_error{
                "outbound= IP address must be specified when using multiple inbound= addresses"};
          multiple = true;
          bind_addr.setIP(link->LocalSocketAddr().getIP());
        });
      }

      link->Bind(this, bind_addr);

      if constexpr (llarp::platform::is_android)
        m_OutboundUDPSocket = link->GetUDPFD().value_or(-1);

      _linkManager.AddLink(std::move(link), false);
      if (m_LinkWorker == nullptr)
        m_LinkWorker = std::make_unique<iwp::Worker>();
      if (m_LinkHasher == nullptr)
        m_LinkHasher = std::make_unique<iwp::Hasher>(_loop);
    }
  }

  const llarp::net::Platform&
  Router::Net() const
  {
    return *llarp::net::Platform::Default_ptr();
  }

  void
  Router::MessageSent(const RouterID& remote, SendStatus status)
  {
    if (status == SendStatus::Success)
    {
      log::debug(logcat, "Message successfully sent to {}", remote);
    }
    else
    {
      log::debug(logcat, "Message failed sending to {}", remote);
    }
  }

}  // namespace llarp
