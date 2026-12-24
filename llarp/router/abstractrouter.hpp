#pragma once

#include <llarp/util/types.hpp>
#include <llarp/router/i_outbound_message_handler.hpp>
#include <llarp/ev/ev.hpp>
#include <llarp/runtime/actor.hpp>
#include <llarp/router_contact.hpp>
#include <llarp/tooling/router_event.hpp>

#include <functional>
#include <memory>
#include <optional>
#include <unordered_set>
#include <vector>

struct llarp_dht_context;

namespace oxenmq
{
  class OxenMQ;
}

namespace llarp
{
  class NodeDB;
  struct Config;
  struct RouterID;
  struct ILinkMessage;
  struct ILinkSession;
  struct PathID_t;
  struct Profiling;
  struct SecretKey;
  struct Signature;
  struct IOutboundMessageHandler;
  struct IOutboundSessionMaker;
  struct ILinkManager;
  struct I_RCLookupHandler;
  struct PeerInfo;
  struct RoutePoker;
  struct KeyManager;
}  // namespace llarp

namespace llarp::dns
{
  class I_SystemSettings;
}  // namespace llarp::dns

namespace llarp::net
{
  class Platform;
}  // namespace llarp::net

namespace llarp::exit
{
  struct Context;
}  // namespace llarp::exit

namespace llarp::iwp
{
  class Worker;
  struct Hasher;
}  // namespace llarp::iwp

namespace llarp::path
{
  struct PathContext;
  class TransitWorker;
  class PathWorker;
  class BuildLimiter;
}  // namespace llarp::path

namespace llarp::routing
{
  struct IMessageHandler;
}  // namespace llarp::routing

namespace llarp::service
{
  struct Context;
}  // namespace llarp::service

namespace llarp::thread
{
  class ThreadPool;
}  // namespace llarp::thread

namespace llarp::vpn
{
  class Platform;
}  // namespace llarp::vpn

namespace llarp
{

  struct AbstractRouter : public std::enable_shared_from_this<AbstractRouter>
  {
#ifdef LOKINET_HIVE
    tooling::RouterHive* hive = nullptr;
#endif

    virtual ~AbstractRouter() = default;

    virtual runtime::Task<bool>
    HandleRecvLinkMessageBuffer(
        std::shared_ptr<ILinkSession> from, std::span<const byte_t> msg) = 0;

    virtual path::TransitWorker&
    transitWorker() = 0;
    virtual path::PathWorker&
    pathWorker() = 0;

    virtual const net::Platform&
    Net() const = 0;

    virtual vpn::Platform*
    GetVPNPlatform() const = 0;

    virtual llarp_dht_context*
    dht() const = 0;

    virtual const std::shared_ptr<NodeDB>&
    nodedb() const = 0;

    virtual const path::PathContext&
    pathContext() const = 0;

    virtual path::PathContext&
    pathContext() = 0;

    virtual const std::unique_ptr<iwp::Worker>&
    linkWorker() const = 0;

    virtual const RouterContact&
    rc() const = 0;

    /// modify our rc
    /// modify returns nullopt if unmodified otherwise it returns the new rc to be sigend and
    /// published out
    virtual void
    ModifyOurRC(std::function<std::optional<RouterContact>(RouterContact)> modify) = 0;

    virtual exit::Context&
    exitContext() = 0;

    virtual const std::shared_ptr<KeyManager>&
    keyManager() const = 0;

    virtual const SecretKey&
    identity() const = 0;

    virtual const SecretKey&
    encryption() const = 0;

    virtual Profiling&
    routerProfiling() = 0;

    virtual const std::unique_ptr<iwp::Hasher>&
    linkHasher() = 0;

    virtual const EventLoop_ptr&
    loop() const = 0;

    /// Router logic, message parsing, and router state live on this actor.
    virtual runtime::Actor&
    logicActor() = 0;

    /// Outbound message queues live on this actor.
    virtual runtime::Actor&
    outboundActor() = 0;

    /// Background crypto/verification work runs on this actor.
    virtual runtime::Actor&
    workerActor() = 0;

    /// Background disk I/O runs on this actor.
    virtual runtime::Actor&
    diskActor() = 0;

    /// schedule coroutine onto crypto worker thread
    virtual runtime::Task<void>
    ScheduleWork() = 0;

    /// schedule coroutine onto disk io thread
    virtual runtime::Task<void>
    ScheduleDiskIO() = 0;

    virtual std::shared_ptr<Config>
    GetConfig() const
    {
      return nullptr;
    }

    virtual service::Context&
    hiddenServiceContext() = 0;

    virtual const service::Context&
    hiddenServiceContext() const = 0;

    virtual IOutboundMessageHandler&
    outboundMessageHandler() = 0;

    virtual IOutboundSessionMaker&
    outboundSessionMaker() = 0;

    virtual ILinkManager&
    linkManager() = 0;

    virtual const std::shared_ptr<RoutePoker>&
    routePoker() const = 0;

    virtual I_RCLookupHandler&
    rcLookupHandler() = 0;

    virtual bool
    Sign(Signature& sig, std::span<const byte_t> buf) const = 0;

    virtual bool
    Configure(std::shared_ptr<Config> conf, bool isSNode, std::shared_ptr<NodeDB> nodedb) = 0;

    virtual bool
    IsServiceNode() const = 0;

    /// Called to determine if we're in a bad state (which gets reported to our oxend) that should
    /// prevent uptime proofs from going out to the network (so that the error state gets noticed).
    /// Currently this means we require a decent number of peers whenever we are fully staked
    /// (active or decommed).
    virtual std::optional<std::string>
    OxendErrorState() const = 0;

    virtual bool
    Run() = 0;

    virtual bool
    IsRunning() const = 0;

    virtual bool
    LooksAlive() const = 0;

    /// stop running the router logic gracefully
    virtual void
    Stop() = 0;

    /// indicate we are about to sleep for a while
    virtual void
    Freeze() = 0;

    /// thaw from long sleep or network changed event
    virtual void
    Thaw() = 0;

    /// non gracefully stop the router
    virtual void
    Die() = 0;

    /// Trigger a pump of low level links. Idempotent.
    virtual void
    TriggerPump() = 0;

    virtual bool
    IsBootstrapNode(RouterID r) const = 0;

    /// Issue immediate teardown of all resources.
    virtual void
    TearDown() = 0;

    virtual const byte_t*
    pubkey() const = 0;

    /// get what our real public ip is if we can know it
    virtual std::optional<std::variant<nuint32_t, nuint128_t>>
    OurPublicIP() const = 0;

    /// connect to N random routers
    virtual runtime::Task<void>
    ConnectToRandomRouters(int N) = 0;

    virtual bool
    TryConnectAsync(RouterContact rc, uint16_t tries) = 0;

    /// called by link when a remote session has no more sessions open
    virtual runtime::Task<void>
    SessionClosed(RouterID remote) = 0;

    /// returns system clock milliseconds since epoch
    virtual llarp_time_t
    Now() const = 0;

    /// returns milliseconds since started
    virtual llarp_time_t
    Uptime() const = 0;

    virtual runtime::Task<std::optional<RouterID>>
    GetRandomGoodRouter() = 0;

    virtual runtime::Task<SendStatus>
    SendToOrQueue(const RouterID& remote, const ILinkMessage& msg) = 0;

    virtual runtime::Task<bool>
    QueueToOrQueue(const RouterID& remote, const ILinkMessage& msg) = 0;

    virtual runtime::Task<bool>
    QueueManyToOrQueue(const RouterID& remote, std::span<const ILinkMessage* const> msgs) = 0;

    virtual runtime::Task<void>
    PersistSessionUntil(const RouterID& remote, llarp_time_t until) = 0;

    virtual runtime::Task<bool>
    ParseRoutingMessageBuffer(
        std::span<const byte_t> buf, routing::IMessageHandler* h, const PathID_t& rxid) = 0;

    /// count the number of service nodes we are connected to
    virtual size_t
    NumberOfConnectedRouters() const = 0;

    /// count the number of clients that are connected to us
    virtual size_t
    NumberOfConnectedClients() const = 0;

    virtual runtime::Task<std::optional<RouterContact>>
    GetRandomConnectedRouter() const = 0;

    virtual void
    HandleDHTLookupForExplore(RouterID remote, const std::vector<RouterContact>& results) = 0;

    /// lookup router by pubkey
    /// if we are a service node this is done direct otherwise it's done via
    /// path
    virtual runtime::Task<std::vector<RouterContact>>
    LookupRouter(RouterID remote) = 0;

    /// check if newRc matches oldRC and update local rc for this remote contact
    /// if valid
    /// returns true on valid and updated
    /// returns false otherwise
    virtual bool
    CheckRenegotiateValid(RouterContact newRc, RouterContact oldRC) = 0;

    /// set router's service node whitelist
    virtual void
    SetRouterWhitelist(
        const std::vector<RouterID>& whitelist,
        const std::vector<RouterID>& greylist,
        const std::vector<RouterID>& unfundedlist) = 0;

    virtual std::unordered_set<RouterID>
    GetRouterWhitelist() const = 0;

    /// snapshot connected link sessions
    virtual runtime::Task<std::vector<PeerInfo>>
    GetPeers(bool randomize = false) const = 0;

    virtual bool
    SessionToRouterAllowed(const RouterID& router) const = 0;

    virtual bool
    PathToRouterAllowed(const RouterID& router) const = 0;

    /// return true if we have an exit as a client
    virtual bool
    HasClientExit() const
    {
      return false;
    };

    RouterID
    PublicKey() const
    {
      return RouterID{pubkey()};
    }

    virtual path::BuildLimiter&
    pathBuildLimiter() = 0;

    /// Record a path build failure attributed to this relay. Clients drop a
    /// relay as invalid after repeated failures in a short window.
    virtual runtime::Task<void>
    RecordPathBuildFailure(RouterID relay) = 0;

    /// Return true if a client currently treats this relay as invalid.
    virtual runtime::Task<bool>
    IsInvalidRelay(RouterID relay) const = 0;

    /// return true if we have at least 1 session to this router in either
    /// direction
    virtual runtime::Task<bool>
    HasSessionTo(RouterID router) const = 0;

    virtual uint32_t
    NextPathBuildNumber() = 0;

    virtual std::string
    ShortName() const = 0;

    /// gossip an rc if required
    virtual void
    GossipRCIfNeeded(const RouterContact rc) = 0;

    virtual std::string
    status_line() = 0;

    /// Templated convenience function to generate a RouterHive event and
    /// delegate to non-templated (and overridable) function for handling.
    template <class EventType, class... Params>
    [[deprecated]] void
    NotifyRouterEvent([[maybe_unused]] Params&&... args) const = delete;

    virtual int
    OutboundUDPSocket() const
    {
      return -1;
    }

   protected:
    /// Virtual function to handle RouterEvent. HiveRouter overrides this in
    /// order to inject the event. The default implementation in Router simply
    /// logs it.
    virtual void
    HandleRouterEvent(tooling::RouterEventPtr event) const = 0;
  };
}  // namespace llarp
