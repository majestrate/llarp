#pragma once

#include <llarp/router/abstractrouter.hpp>

#include <llarp/bootstrap.hpp>
#include <llarp/config/config.hpp>
#include <llarp/config/key_manager.hpp>
#include <llarp/crypto/types.hpp>
#include <llarp/ev/ev.hpp>
#include <llarp/exit/context.hpp>
#include <llarp/handlers/tun.hpp>
#include <llarp/link/link_manager.hpp>
#include <llarp/link/server.hpp>
#include <llarp/messages/link_message_parser.hpp>
#include <llarp/nodedb.hpp>
#include <llarp/path/path_context.hpp>
#include <llarp/path/path_health_tracker.hpp>
#include <llarp/profiling.hpp>
#include <llarp/router_contact.hpp>
#include <llarp/router/outbound_message_handler.hpp>
#include <llarp/router/outbound_session_maker.hpp>
#include <llarp/router/rc_gossiper.hpp>
#include <llarp/router/rc_lookup_handler.hpp>
#include <llarp/router/route_poker.hpp>
#include <llarp/routing/message_parser.hpp>
#include <llarp/service/context.hpp>
#include <llarp/util/buffer.hpp>
#include <llarp/util/fs.hpp>
#include <llarp/util/time.hpp>
#include <llarp/iwp/worker.hpp>
#include <llarp/runtime/actor.hpp>
#include <functional>
#include <memory>
#include <vector>

namespace llarp
{

  struct Router : public AbstractRouter, public ILinkEventHandler
  {
    llarp_time_t _lastPump = 0s;

    // transient iwp encryption key
    fs::path transport_keyfile;

    // long term identity key
    fs::path ident_keyfile;

    fs::path encryption_keyfile;

    // path to write our self signed rc to
    fs::path our_rc_file;

    // our router contact
    RouterContact _rc;

    path::BuildLimiter m_PathBuildLimiter;

    std::shared_ptr<EventLoopWakeup> m_Pump;
    std::shared_ptr<EventLoopTicker> m_Ticker;
    std::unique_ptr<iwp::Worker> m_LinkWorker;
    std::unique_ptr<iwp::Hasher> m_LinkHasher;

    const std::unique_ptr<iwp::Worker>&
    linkWorker() const override
    {
      return m_LinkWorker;
    }
    const std::unique_ptr<iwp::Hasher>&
    linkHasher() override
    {
      return m_LinkHasher;
    }

    path::BuildLimiter&
    pathBuildLimiter() override
    {
      return m_PathBuildLimiter;
    }

    runtime::Task<void>
    RecordPathBuildFailure(RouterID relay) override;

    runtime::Task<bool>
    IsInvalidRelay(RouterID relay) const override;

    path::TransitWorker&
    transitWorker() override
    {
      return m_TransitWorker;
    }

    path::PathWorker&
    pathWorker() override
    {
      return m_PathWorker;
    }

    const llarp::net::Platform&
    Net() const override;

    llarp_dht_context*
    dht() const override
    {
      return _dht;
    }

    std::optional<std::variant<nuint32_t, nuint128_t>>
    OurPublicIP() const override;

    const std::shared_ptr<NodeDB>&
    nodedb() const override
    {
      return _nodedb;
    }

    const path::PathContext&
    pathContext() const override
    {
      return paths;
    }

    path::PathContext&
    pathContext() override
    {
      return paths;
    }

    const RouterContact&
    rc() const override
    {
      return _rc;
    }

    void
    TearDown() override;

    void
    ModifyOurRC(std::function<std::optional<RouterContact>(RouterContact)> modify) override;

    void
    SetRouterWhitelist(
        const std::vector<RouterID>& whitelist,
        const std::vector<RouterID>& greylist,
        const std::vector<RouterID>& unfunded) override;

    std::unordered_set<RouterID>
    GetRouterWhitelist() const override
    {
      return _rcLookupHandler.Whitelist();
    }

    exit::Context&
    exitContext() override
    {
      return _exitContext;
    }

    const std::shared_ptr<KeyManager>&
    keyManager() const override
    {
      return m_keyManager;
    }

    const SecretKey&
    identity() const override
    {
      return _identity;
    }

    const SecretKey&
    encryption() const override
    {
      return _encryption;
    }

    Profiling&
    routerProfiling() override
    {
      return _routerProfiling;
    }

    const EventLoop_ptr&
    loop() const override
    {
      return _loop;
    }

    runtime::Actor&
    logicActor() override
    {
      return m_LogicActor;
    }

    runtime::Actor&
    outboundActor() override
    {
      return _outboundMessageHandler.actor();
    }

    runtime::Actor&
    workerActor() override
    {
      return m_WorkerActor;
    }

    runtime::Actor&
    diskActor() override
    {
      return m_DiskActor;
    }

    vpn::Platform*
    GetVPNPlatform() const override
    {
      return _vpnPlatform.get();
    }

    runtime::Task<void>
    ScheduleWork() override;

    runtime::Task<void>
    ScheduleDiskIO() override;

    /// return true if we look like we are a decommissioned service node
    bool
    LooksDecommissioned() const;

    /// return true if we look like we are a registered, fully-staked service node (either active or
    /// decommissioned).  This condition determines when we are allowed to (and attempt to) connect
    /// to other peers when running as a service node.
    bool
    LooksFunded() const;

    /// return true if we a registered service node; not that this only requires a partial stake,
    /// and does not imply that this service node is *active* or fully funded.
    bool
    LooksRegistered() const;

    /// return true if we look like we are allowed and able to test other routers
    bool
    ShouldTestOtherRouters() const;

    std::optional<SockAddr> _ourAddress;

    EventLoop_ptr _loop;
    std::shared_ptr<vpn::Platform> _vpnPlatform;
    runtime::Actor m_LogicActor;
    runtime::Actor m_WorkerActor;
    runtime::Actor m_DiskActor;
    mutable path::PathBuildFailureTracker m_PathBuildFailures;
    path::PathContext paths;
    path::TransitWorker m_TransitWorker;
    path::PathWorker m_PathWorker;
    exit::Context _exitContext;
    SecretKey _identity;
    SecretKey _encryption;
    llarp_dht_context* _dht = nullptr;
    std::shared_ptr<NodeDB> _nodedb;
    llarp_time_t _startedAt;

    llarp_time_t
    Uptime() const override;

    bool
    Sign(Signature& sig, std::span<const byte_t> buf) const override;

    /// how often do we resign our RC? milliseconds.
    // TODO: make configurable
    llarp_time_t rcRegenInterval = 1h;

    LinkMessageParser inbound_link_msg_parser;
    routing::InboundMessageParser inbound_routing_msg_parser;

    service::Context _hiddenServiceContext;

    service::Context&
    hiddenServiceContext() override
    {
      return _hiddenServiceContext;
    }

    const service::Context&
    hiddenServiceContext() const override
    {
      return _hiddenServiceContext;
    }

    llarp_time_t _lastTick = 0s;

    bool
    LooksAlive() const override
    {
      const llarp_time_t now = Now();
      return now <= _lastTick || (now - _lastTick) <= llarp_time_t{30000};
    }

    /// bootstrap RCs
    BootstrapList bootstrapRCList;

    const std::shared_ptr<RoutePoker>&
    routePoker() const override
    {
      return m_RoutePoker;
    }

    std::shared_ptr<RoutePoker> m_RoutePoker;

    void
    TriggerPump() override;

    runtime::Task<void>
    PumpLL();

    const llarp_time_t _randomStartDelay;

    Profiling _routerProfiling;
    fs::path _profilesFile;
    OutboundMessageHandler _outboundMessageHandler;
    OutboundSessionMaker _outboundSessionMaker;
    LinkManager _linkManager;
    RCLookupHandler _rcLookupHandler;
    RCGossiper _rcGossiper;

    std::string
    status_line() override;

    using Clock_t = std::chrono::steady_clock;
    using TimePoint_t = Clock_t::time_point;

    TimePoint_t m_NextExploreAt;

    IOutboundMessageHandler&
    outboundMessageHandler() override
    {
      return _outboundMessageHandler;
    }

    IOutboundSessionMaker&
    outboundSessionMaker() override
    {
      return _outboundSessionMaker;
    }

    ILinkManager&
    linkManager() override
    {
      return _linkManager;
    }

    I_RCLookupHandler&
    rcLookupHandler() override
    {
      return _rcLookupHandler;
    }

    inline int
    OutboundUDPSocket() const override
    {
      return m_OutboundUDPSocket;
    }

    void
    GossipRCIfNeeded(const RouterContact rc) override;

    explicit Router(EventLoop_ptr loop, std::shared_ptr<vpn::Platform> vpnPlatform);

    ~Router() override;

    runtime::Task<bool>
    HandleRecvLinkMessageBuffer(
        std::shared_ptr<ILinkSession> from, std::span<const byte_t> msg) override;

    runtime::Task<void>
    HandleRecvLinkMessageBatch(
        std::shared_ptr<ILinkSession> from, std::vector<ILinkSession::Message_t> msgs);

    runtime::Task<void>
    RunPumpLoop();

    runtime::Task<void>
    StartLogicLoop();

    runtime::Task<void>
    RunTickLoop();

    runtime::Task<void>
    RunReachabilityLoop();

    runtime::Task<void>
    RunTickerLoop();

    runtime::Task<void>
    StopAsync();

    runtime::Task<void>
    WriteRCAsync(RouterContact rc, std::string fname);

    runtime::Task<void>
    SaveProfilesAsync(fs::path path);

    void
    InitInboundLinks();

    void
    InitOutboundLinks();

    runtime::Task<std::optional<RouterID>>
    GetRandomGoodRouter() override;

    /// initialize us as a service node
    /// return true on success
    bool
    InitServiceNode();

    bool
    IsRunning() const override;

    /// return true if we are running in service node mode
    bool
    IsServiceNode() const override;

    std::optional<std::string>
    OxendErrorState() const override;

    void
    Close();

    bool
    Configure(std::shared_ptr<Config> conf, bool isSNode, std::shared_ptr<NodeDB> nodedb) override;

    void
    Freeze() override;

    void
    Thaw() override;

    bool
    Run() override;

    /// stop running the router logic gracefully
    void
    Stop() override;

    /// non graceful stop router
    void
    Die() override;

    /// close all sessions and shutdown all links
    void
    StopLinks();

    runtime::Task<void>
    PersistSessionUntil(const RouterID& remote, llarp_time_t until) override;

    bool
    EnsureIdentity();

    bool
    EnsureEncryptionKey();

    bool
    SessionToRouterAllowed(const RouterID& router) const override;
    bool
    PathToRouterAllowed(const RouterID& router) const override;

    void
    HandleSaveRC() const;

    bool
    SaveRC();

    /// return true if we are a client with an exit configured
    bool
    HasClientExit() const override;

    const byte_t*
    pubkey() const override
    {
      return seckey_topublic(_identity);
    }

    void
    try_connect(fs::path rcfile);

    bool
    TryConnectAsync(RouterContact rc, uint16_t tries) override;

    /// send to remote router or queue for sending
    /// NOT threadsafe
    /// MUST be called in the logic thread
    runtime::Task<SendStatus>
    SendToOrQueue(const RouterID& remote, const ILinkMessage& msg) override;

    runtime::Task<bool>
    QueueToOrQueue(const RouterID& remote, const ILinkMessage& msg) override;

    runtime::Task<bool>
    QueueManyToOrQueue(const RouterID& remote, std::span<const ILinkMessage* const> msgs) override;

    runtime::Task<std::vector<PeerInfo>>
    GetPeers(bool randomize = false) const override;

    bool IsBootstrapNode(RouterID) const override;

    /// check if newRc matches oldRC and update local rc for this remote contact
    /// if valid
    /// returns true on valid and updated
    /// returns false otherwise
    bool
    CheckRenegotiateValid(RouterContact newRc, RouterContact oldRC) override;

    /// called by link when a remote session has no more sessions open
    runtime::Task<void>
    SessionClosed(RouterID remote) override;

    /// called by link when an unestablished connection times out
    void
    ConnectionTimedOut(ILinkSession* session);

    /// called by link when session is fully established
    bool
    ConnectionEstablished(ILinkSession* session, bool inbound);

    /// call internal router ticker
    runtime::Task<void>
    Tick();

    llarp_time_t
    Now() const override
    {
      return llarp::time_now_ms();
    }

    /// parse a routing message in a buffer and handle it with a handler if
    /// successful parsing return true on parse and handle success otherwise
    /// return false
    runtime::Task<bool>
    ParseRoutingMessageBuffer(
        std::span<const byte_t> buf, routing::IMessageHandler* h, const PathID_t& rxid) override;

    runtime::Task<void>
    ConnectToRandomRouters(int N) override;

    /// count the number of unique service nodes connected via pubkey
    size_t
    NumberOfConnectedRouters() const override;

    /// count the number of unique clients connected by pubkey
    size_t
    NumberOfConnectedClients() const override;

    runtime::Task<std::optional<RouterContact>>
    GetRandomConnectedRouter() const override;

    void
    HandleDHTLookupForExplore(RouterID remote, const std::vector<RouterContact>& results) override;

    runtime::Task<std::vector<RouterContact>>
    LookupRouter(RouterID remote) override;

    runtime::Task<bool>
    HasSessionTo(RouterID remote) const override;

    std::string
    ShortName() const override;

    uint32_t
    NextPathBuildNumber() override;

    void
    AfterStopLinks();

    runtime::Task<void>
    AfterStopIssued();

    std::shared_ptr<Config> m_Config;

    std::shared_ptr<Config>
    GetConfig() const override
    {
      return m_Config;
    }

    int m_OutboundUDPSocket = -1;

   private:
    llarp_time_t m_LastStatsReport = 0s;
    std::shared_ptr<llarp::KeyManager> m_keyManager;

    uint32_t path_build_count = 0;

    consensus::reachability_testing m_routerTesting;

    bool
    ShouldReportStats(llarp_time_t now) const;

    runtime::Task<void>
    ReportStats();

    const RouterContact&
    GetOurRC() const override
    {
      return rc();
    }

    runtime::Task<bool>
    HandleLinkMessage(std::shared_ptr<ILinkSession> session, std::span<const byte_t> data) override
    {
      return HandleRecvLinkMessageBuffer(std::move(session), data);
    }

    runtime::Task<void>
    HandleLinkMessages(
        std::shared_ptr<ILinkSession> session, std::vector<ILinkSession::Message_t> msgs) override
    {
      return HandleRecvLinkMessageBatch(std::move(session), std::move(msgs));
    }

    runtime::Task<bool>
    SignLinkBuffer(Signature& sig, std::span<const byte_t> buf) override
    {
      co_await workerActor().schedule();
      co_return Sign(sig, buf);
    }

    void
    OnPumpDone() override
    {
      TriggerPump();
    }

    runtime::Task<void>
    OnBeforeConnect(RouterContact rc) override;

    runtime::Task<void>
    OnSessionEstablished(std::shared_ptr<ILinkSession> session, bool inbound) override;

    runtime::Task<void>
    OnSessionRenegotiate(RouterContact newrc, RouterContact oldrc) override;

    runtime::Task<void>
    OnConnectionTimedOut(std::shared_ptr<ILinkSession> session) override;

    runtime::Task<void>
    OnSessionClosed(RouterID remote) override;

    runtime::Task<void>
    TestReachability(RouterID router, int previous_fails);

    bool
    UpdateOurRC(bool rotateKeys = false);

    bool
    FromConfig(const Config& conf);

    void
    MessageSent(const RouterID& remote, SendStatus status);

    bool
    TooFewPeers() const;

    std::atomic<bool> _stopping;
    std::atomic<bool> _running;
    bool ready = false;

    // use file based logging?
    bool m_UseFileLogging = false;

    /// should we obey the service node whitelist?
    bool whitelistRouters = false;

    bool m_isServiceNode = false;

    // should we be sending padded messages every interval?
    bool sendPadding = false;

   protected:
    virtual void
    HandleRouterEvent(tooling::RouterEventPtr event) const override;

    virtual bool
    disableGossipingRC_TestingOnly()
    {
      return false;
    };
  };

}  // namespace llarp
