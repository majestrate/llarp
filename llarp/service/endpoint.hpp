#pragma once
#include <llarp/dht/messages/gotrouter.hpp>
#include <llarp/ev/ev.hpp>
#include <llarp/net/ip_range_map.hpp>
#include <llarp/path/path.hpp>
#include <llarp/path/pathbuilder.hpp>
#include <llarp/util/thread/ordered_completion_queue.hpp>

// --- begin kitchen sink headers ----
#include <llarp/service/address.hpp>
#include <llarp/service/handler.hpp>
#include <llarp/service/identity.hpp>
#include <llarp/service/pendingbuffer.hpp>
#include <llarp/service/protocol.hpp>
#include <llarp/service/sendcontext.hpp>
#include <llarp/service/protocol_type.hpp>
#include <llarp/service/session.hpp>
#include <llarp/service/lookup.hpp>
#include <llarp/service/endpoint_types.hpp>
#include <llarp/endpoint_base.hpp>
#include <llarp/service/auth.hpp>
// ----- end kitchen sink headers -----

#include <array>
#include <atomic>
#include <cstddef>
#include <cstdint>
#include <optional>
#include <unordered_map>
#include <unordered_set>
#include <variant>
#include <vector>

#include <llarp/vpn/egres_packet_router.hpp>
#include <llarp/dns/srv_data.hpp>
#include <llarp/runtime/actor.hpp>

namespace llarp
{
  struct NetworkConfig;
  struct DnsConfig;
}  // namespace llarp

namespace llarp::exit
{
  struct BaseSession;
}  // namespace llarp::exit

// minimum time between introset shifts
#ifndef MIN_SHIFT_INTERVAL
#define MIN_SHIFT_INTERVAL 5s
#endif

namespace llarp::service
{
  struct AsyncKeyExchange;
  struct Context;
  struct EndpointState;
  struct OutboundContext;

  /// minimum interval for publishing introsets
  inline constexpr auto IntrosetPublishInterval = path::intro_path_spread / 2;

  /// how agressively should we retry publishing introset on failure
  inline constexpr auto IntrosetPublishRetryCooldown = 1s;

  /// how aggressively should we retry looking up introsets
  inline constexpr auto IntrosetLookupCooldown = 250ms;

  /// number of unique snodes we want to talk to do to ons lookups
  inline constexpr size_t MIN_ENDPOINTS_FOR_LNS_LOOKUP = 2;

  struct IntroSetLookup
  {
    IntroSet introset;
    RouterID endpoint;
    uint64_t relayOrder = 0;
  };

  struct Endpoint : public path::Builder,
                    public ILookupHolder,
                    public IDataHandler,
                    public EndpointBase
  {
    friend SendContext;

    Endpoint(AbstractRouter* r, Context* parent);
    ~Endpoint() override;

    std::weak_ptr<bool>
    AliveToken() const;

    /// return true if we are ready to recv packets from the void.
    /// really should be ReadyForInboundTraffic() but the diff is HUGE and we need to rewrite this
    /// component anyways.
    bool
    IsReady() const;

    void
    QueueRecvData(RecvDataEvent ev) override;

    /// return true if our introset has expired intros
    bool
    IntrosetIsStale() const;

    /// construct parameters for notify hooks
    virtual std::unordered_map<std::string, std::string>
    NotifyParams() const;

    virtual bool
    Configure(const NetworkConfig& conf, const DnsConfig& dnsConf);

    runtime::Task<void>
    Tick(llarp_time_t now) override;

    /// return true if we have a resolvable ip address
    virtual bool
    HasIfAddr() const;

    virtual std::string
    GetIfName() const = 0;

    std::optional<ConvoTag>
    GetBestConvoTagFor(std::variant<Address, RouterID> addr) const override;

    std::optional<ConvoTag>
    GetBestInboundConvoTagFor(const Address& remote) const;

    /// get our ifaddr if it is set
    virtual net::ipv6addr_t
    GetIfAddr() const;

    /// get the exit policy for our exit if we have one
    /// override me
    virtual std::optional<net::TrafficPolicy>
    GetExitPolicy() const;

    /// get the ip ranges we claim to own
    /// override me
    virtual std::set<IPRange>
    GetOwnedRanges() const;

    virtual void
    Thaw();

    void
    ResetInternalState() override;

    /// loop (via router)
    /// use when sending any data on a path
    const EventLoop_ptr&
    Loop() override;

    AbstractRouter*
    Router();

    virtual bool
    LoadKeyFile();

    virtual bool
    Start();

    std::string
    Name() const override;

    AddressVariant_t
    LocalAddress() const override;

    std::optional<SendStat>
    GetStatFor(AddressVariant_t remote) const override;

    std::unordered_set<AddressVariant_t>
    AllRemoteEndpoints() const override;

    bool
    ShouldPublishDescriptors(llarp_time_t now) const override;

    void
    SRVRecordsChanged() override;

    void
    HandlePathDied(path::Path_ptr p) override;

    virtual vpn::EgresPacketRouter*
    EgresPacketRouter();

    virtual vpn::NetworkInterface*
    GetVPNInterface();

    bool
    PublishIntroSet(const EncryptedIntroSet& i, AbstractRouter* r) override;

    bool
    PublishIntroSetVia(
        const EncryptedIntroSet& i, AbstractRouter* r, path::Path_ptr p, uint64_t relayOrder);

    bool
    HandleGotIntroMessage(std::shared_ptr<const dht::GotIntroMessage> msg) override;

    bool
    HandleGotRouterMessage(std::shared_ptr<const dht::GotRouterMessage> msg) override;

    bool
    HandleGotNameMessage(std::shared_ptr<const dht::GotNameMessage> msg) override;

    runtime::Task<void>
    HandleHiddenServiceFrame(path::Path_ptr p, service::ProtocolFrame msg);

    runtime::Task<bool>
    HandlePathHiddenServiceFrame(path::Path_ptr p, service::ProtocolFrame&& msg) override;

    bool
    HandlePathHiddenServiceFrameFast(path::Path_ptr p, service::ProtocolFrame&& msg) override;

    bool
    TryFastHiddenServiceFrame(path::Path_ptr p, service::ProtocolFrame& frame);

    /// sets how we authenticate with remote address
    void
    SetAuthInfoForEndpoint(Address remote, AuthInfo info);

    virtual net::ipv6addr_t ObtainIPForAddr(std::variant<Address, RouterID>) = 0;

    /// get a key for ip address
    virtual std::optional<std::variant<service::Address, RouterID>>
    ObtainAddrForIP(net::ipv6addr_t ip) const = 0;

    // virtual bool
    // HasServiceAddress(const AlignedBuffer< 32 >& addr) const = 0;

    /// return true if we have a pending job to build to a hidden service but
    /// it's not done yet
    bool
    HasPendingPathToService(const Address& remote) const;

    bool
    HasPendingOutboundFlush(const Address& remote) const
    {
      return m_PendingOutboundFlushes.contains(remote);
    }

    bool
    HandleDataMessage(
        path::Path_ptr path, const PathID_t from, std::shared_ptr<ProtocolMessage> msg) override;

    /// handle packet io from service node or hidden service to frontend
    virtual bool
    HandleInboundPacket(
        const ConvoTag tag, std::span<const byte_t> pkt, ProtocolType t, uint64_t seqno) = 0;

    /// zero-copy overload for owned inbound packet buffers
    virtual bool
    HandleInboundPacket(
        const ConvoTag tag, std::vector<byte_t>&& pkt, ProtocolType t, uint64_t seqno);

    // virtual bool
    // HandleWriteIPPacket(std::span<const byte_t> pkt,
    //                    std::function< huint128_t(void) > getFromIP) = 0;

    bool
    ProcessDataMessage(std::shared_ptr<ProtocolMessage> msg);

    /// ensure that we know a router, looks up if it doesn't
    void
    EnsureRouterIsKnown(const RouterID& router);

    /// lookup a router via closest path
    runtime::Task<std::optional<std::vector<RouterContact>>>
    LookupRouterAnon(RouterID router);

    runtime::Task<std::optional<std::variant<Address, RouterID>>>
    LookupNameAsync(std::string name) override;

    runtime::Task<std::vector<dns::SRVData>>
    LookupServiceAsync(std::string name, std::string service) override;

    /// called on event loop pump
    virtual runtime::Task<void>
    Pump(llarp_time_t now);

    /// stop this endpoint
    bool
    Stop() override;

    const Identity&
    GetIdentity() const;

    void
    MapExitRange(IPRange range, service::Address exit);

    void
    UnmapExitRange(IPRange range);

    void
    UnmapRangeByExit(IPRange range, std::string exit);

    runtime::Task<std::pair<bool, std::string>>
    map_exit(std::string name, std::string token, std::vector<IPRange> ranges);

    void
    PutLookup(IServiceLookup* lookup, uint64_t txid) override;

    void
    HandlePathBuilt(path::Path_ptr path) override;

    bool
    HandlePathDataDrop(path::Path_ptr p, const PathID_t& dst, uint64_t s) override;

    using PendingBufferQueue = std::deque<PendingBuffer>;

    size_t
    RemoveAllConvoTagsFor(service::Address remote);

    bool
    WantsOutboundSession(const Address&) const override;

    /// this MUST be called if you want to call EnsurePathTo on the given address
    void MarkAddressOutbound(AddressVariant_t) override;

    bool
    ShouldBundleRC() const override;

    void
    BlacklistSNode(const RouterID snode) override;

    /// maybe get an endpoint variant given its convo tag
    std::optional<std::variant<Address, RouterID>>
    GetEndpointWithConvoTag(ConvoTag t) const override;

    bool
    HasConvoTag(const ConvoTag& t) const override;

    bool
    ShouldBuildMore(llarp_time_t now) const override;

    path::PathRole
    GetRoles() const override;

    virtual llarp_time_t
    PathAlignmentTimeout() const;

    runtime::Task<std::optional<ConvoTag>>
    EnsurePathTo(std::variant<Address, RouterID> addr, llarp_time_t timeout) override;

    static constexpr auto DefaultPathEnsureTimeout = 2s;

    runtime::Task<OutboundContext*>
    EnsurePathToService(Address remote, llarp_time_t timeoutMS = DefaultPathEnsureTimeout);

    void
    InformPathToService(const Address remote, OutboundContext* ctx);

    /// ensure a path to a service node by public key
    runtime::Task<std::pair<std::shared_ptr<exit::BaseSession>, ConvoTag>>
    EnsurePathToSNode(RouterID remote);

    /// return true if this endpoint is trying to lookup this router right now
    bool
    HasPendingRouterLookup(const RouterID remote) const;

    bool
    HasPathToSNode(const RouterID remote) const;

    bool
    HasFlowToService(const Address remote) const;

    bool
    BeginIntroAuth(const ConvoTag& tag);

    void
    EndIntroAuth(const ConvoTag& tag);

    bool
    InsertSessionIfAbsent(
        const ConvoTag& tag,
        const ServiceInfo& info,
        bool inbound,
        const Introduction& replyIntro,
        const SharedSecret& sharedKey);

    void
    NotifyVerifiedInboundTraffic(const ConvoTag& tag, const Address& remote);

    void
    PutSenderFor(const ConvoTag& tag, const ServiceInfo& info, bool inbound) override;

    bool
    HasInboundConvo(const Address& addr) const override;

    bool
    HasOutboundConvo(const Address& addr) const override;

    bool
    GetCachedSessionKeyFor(const ConvoTag& remote, SharedSecret& secret) const override;
    void
    PutCachedSessionKeyFor(const ConvoTag& remote, const SharedSecret& secret) override;

    bool
    GetSenderFor(const ConvoTag& remote, ServiceInfo& si) const override;

    void
    PutIntroFor(const ConvoTag& remote, const Introduction& intro) override;

    bool
    GetIntroFor(const ConvoTag& remote, Introduction& intro) const override;

    void
    RemoveConvoTag(const ConvoTag& remote) override;

    void
    ConvoTagTX(const ConvoTag& remote) override;

    void
    ConvoTagRX(const ConvoTag& remote) override;

    void
    PutReplyIntroFor(const ConvoTag& remote, const Introduction& intro) override;

    bool
    GetReplyIntroFor(const ConvoTag& remote, Introduction& intro) const override;

    bool
    GetConvoTagsForService(const Address& si, std::set<ConvoTag>& tag) const override;

    void
    PutNewOutboundContext(const IntroSet& introset, llarp_time_t timeLeftToAlign);

    std::optional<uint64_t>
    GetSeqNoForConvo(const ConvoTag& tag);

    /// count unique endpoints we are talking to
    size_t
    UniqueEndpoints() const;

    bool
    HasExit() const;

    runtime::Task<std::optional<std::vector<RouterContact>>>
    GetHopsForBuild() override;

    runtime::Task<std::optional<std::vector<RouterContact>>>
    GetHopsForBuildWithEndpoint(RouterID endpoint);

    void
    PathBuildStarted(path::Path_ptr path) override;

    virtual void
    IntroSetPublishFail();
    virtual void
    IntroSetPublished();

    runtime::Task<std::optional<AuthResult>>
    AsyncProcessAuthMessage(std::shared_ptr<ProtocolMessage> msg);

    void
    SendAuthResult(path::Path_ptr path, PathID_t replyPath, ConvoTag tag, AuthResult st);

    uint64_t
    GenTXID();

    void
    SendResetConvoTag(ConvoTag tag, path::Path_ptr path, PathID_t from);

    void
    ResetConvoTag(ConvoTag tag, path::Path_ptr path, PathID_t from);

    const std::set<RouterID>&
    SnodeBlacklist() const;

    // Looks up the ConvoTag and, if it exists, calls SendToOrQueue to send it to a remote client
    // or a snode (or nothing, if the convo tag is unknown).
    bool
    SendToOrQueue(ConvoTag tag, std::span<const byte_t> payload, ProtocolType t) override;

    virtual bool
    SendToOrQueue(ConvoTag tag, std::vector<byte_t>& payload, ProtocolType t);

    bool
    SendToOrQueue(ConvoTag tag, std::vector<byte_t>&& payload, ProtocolType t);

    // Send a to (or queues for sending) to either an address or router id
    bool
    SendToOrQueue(
        const std::variant<Address, RouterID>& addr,
        std::span<const byte_t> payload,
        ProtocolType t);

    bool
    SendToOrQueue(
        const std::variant<Address, RouterID>& addr, std::vector<byte_t>&& payload, ProtocolType t);

    // Sends to (or queues for sending) to a remote client
    bool
    SendToOrQueue(const Address& addr, std::span<const byte_t> payload, ProtocolType t);

    bool
    SendToOrQueue(const Address& addr, std::vector<byte_t>&& payload, ProtocolType t);

    // Sends to (or queues for sending) to a router
    bool
    SendToOrQueue(const RouterID& addr, std::span<const byte_t> payload, ProtocolType t);

    bool
    SendToOrQueue(const RouterID& addr, std::vector<byte_t>&& payload, ProtocolType t);

    std::optional<AuthInfo>
    MaybeGetAuthInfoForEndpoint(service::Address addr);

   protected:
    /// parent context that owns this endpoint
    Context* const context;

    virtual bool
    SupportsV6() const = 0;

    void
    RegenAndPublishIntroSet();

   private:
    runtime::Task<void>
    VerifyGotRouterAsync(RouterContact rc, dht::GotRouterMessage_constptr msg);

    runtime::Task<void>
    FlushPendingTrafficBatchAsync(
        std::shared_ptr<path::PathSet> epRef,
        thread::KeyedTicket ticket,
        std::deque<ProtocolMessage> msgs,
        path::Path_ptr p,
        SharedSecret K,
        Introduction replyIntro,
        ConvoTag tag,
        uint16_t priority,
        bool isAck);

    runtime::Task<void>
    HandleVerifyGotRouter(dht::GotRouterMessage_constptr msg, RouterID id, bool valid);

    bool
    OnLookup(
        const service::Address& addr,
        std::optional<IntroSet> i,
        const RouterID& endpoint,
        llarp_time_t timeLeft,
        uint64_t relayOrder);

    virtual bool
    SetupNetworking();

    virtual bool
    IsolationFailed();

    /// return true if we are ready to do outbound and inbound traffic
    bool
    ReadyForNetwork() const;

   protected:
    bool
    ReadyToDoLookup(size_t num_paths) const;
    path::Path::UniqueEndpointSet_t
    GetUniqueEndpointsForLookup() const;

    RecvPacketQueue_t m_InboundTrafficQueue;

   public:
    SendMessageQueue_t m_SendQueue;

   protected:
    void
    FlushRecvData();

    friend struct EndpointUtil;

    // clang-format off
    const IntroSet& introSet() const;
    IntroSet&       introSet();

    using ConvoMap = std::unordered_map<ConvoTag, Session>;
    const ConvoMap& Sessions() const;
    ConvoMap&       Sessions();
    // clang-format on
    thread::Queue<RecvDataEvent> m_RecvQueue;

   private:
    struct OrderedRecvBatch
    {
      path::Path_ptr fromPath;
      PathID_t pathid;
      std::vector<std::shared_ptr<ProtocolMessage>> msgs;
    };

    struct EncodedSendEvent
    {
      std::vector<byte_t> payload;
      TunnelNonce nonce{};
      path::Path_ptr path;
      ConvoTag tag{};
      size_t overhead = 0;
      size_t total_size = 0;
      uint16_t priority = 0;
    };

    struct EncodedSendBatch
    {
      ConvoTag tag{};
      std::vector<EncodedSendEvent> events;
    };

    static constexpr size_t MaxInFlightSendBatchesPerConvo = 8;
    static constexpr size_t MaxInFlightAckBatchesPerConvo = 8;
    static constexpr size_t MaxPendingDataPacketsPerRemote = 512;
    static constexpr size_t MaxPendingAckPacketsPerRemote = 256;

    thread::KeyedOrderedCompletionQueue<ConvoTag, OrderedRecvBatch> m_OrderedRecv;
    thread::KeyedOrderedCompletionQueue<ConvoTag, EncodedSendBatch> m_OrderedAckSend;
    thread::KeyedOrderedCompletionQueue<ConvoTag, EncodedSendBatch> m_OrderedSend;
    std::unordered_map<ConvoTag, size_t> m_InFlightAckBatches;
    std::unordered_map<ConvoTag, size_t> m_InFlightSendBatches;
    std::unordered_set<ConvoTag> m_InFlightIntroTags;
    std::unordered_set<Address> m_PendingOutboundFlushes;
    bool m_OrderedRecvRetryArmed{false};
    bool m_OrderedSendRetryArmed{false};
    size_t m_InboundDrainCursor{0};
    size_t m_SendDrainCursor{0};
    size_t m_PendingFlushCursor{0};
    uint64_t m_PendingTrafficDrops{0};
    uint64_t m_LastLoggedPendingTrafficDrops{0};

   protected:
    IDataHandler* m_DataHandler = nullptr;
    Identity m_Identity;
    net::IPRangeMap<service::Address> m_ExitMap;
    std::unique_ptr<EndpointState> m_state;
    std::shared_ptr<IAuthPolicy> m_AuthPolicy;
    std::unordered_map<Address, AuthInfo> m_RemoteAuthInfos;

    /// (lns name, optional exit range, optional auth info) for looking up on startup
    std::unordered_map<std::string, std::pair<std::optional<IPRange>, std::optional<AuthInfo>>>
        m_StartupLNSMappings;

   private:
    llarp_time_t m_LastIntrosetRegenAttempt = 0s;

   protected:
    /// for rate limiting introset lookups
    util::DecayingHashSet<Address> m_IntrosetLookupFilter;

    /// for rate limiting NodeDB router checks on inbound traffic
    util::DecayingHashSet<RouterID> m_KnownRoutersFilter{60s};

   private:
    void
    FlushPendingTraffic();

    bool
    StopLocal();

    runtime::Task<void>
    ResolveStartupLNSMapping(
        std::string name, std::pair<std::optional<IPRange>, std::optional<AuthInfo>> info);

    runtime::Task<void>
    SendToSNodeAsync(RouterID addr, std::shared_ptr<net::IPPacket> pkt, ProtocolType t);

    runtime::Task<void>
    FlushPendingTrafficForService(Address remote);

    runtime::Task<std::vector<IntroSetLookup>>
    SendIntrosetLookups(Address remote, llarp_time_t timeout);

    runtime::Task<void>
    CollectIntrosetLookupsOnPath(
        Address remote,
        path::Path_ptr path,
        uint64_t order,
        llarp_time_t timeout,
        std::vector<IntroSetLookup>& found);

    std::shared_ptr<bool> m_Alive{std::make_shared<bool>(true)};

    void
    TriggerOrderedRecvFlush();

    void
    FlushOrderedRecv();

    runtime::Task<void>
    RetryOrderedRecvAfter(llarp_time_t delay);

    void
    TriggerOrderedSendFlush();

    void
    FlushOrderedSend();

    runtime::Task<void>
    RetryOrderedSendAfter(llarp_time_t delay);

   protected:
    void
    TriggerRecvFlush();

    void
    TriggerTrafficFlush();

    void
    TriggerPumpFlush();

    OverheadStats m_Overhead{};
    bool m_PublishIntroSet = true;
    std::atomic<bool> m_RecvFlushScheduled{false};
    std::atomic<bool> m_TrafficFlushScheduled{false};
    std::atomic<bool> m_PumpFlushScheduled{false};
    std::atomic<bool> m_PumpFlushDirty{false};
    static constexpr size_t IntroSelectionBuckets = 64;
    uint64_t m_IntroSelectionSalt{0};
    mutable std::array<std::atomic<size_t>, IntroSelectionBuckets> m_IntroSelectionCursors{};
    mutable runtime::Actor m_Actor;

   public:
    thread::KeyedTicket
    AllocateRecvTicket(const ConvoTag& tag);

    void
    EnqueueOrderedRecv(
        const ConvoTag& tag,
        thread::KeyedTicket ticket,
        path::Path_ptr fromPath,
        PathID_t pathid,
        std::vector<std::shared_ptr<ProtocolMessage>> msgs);

    void
    TriggerPump();

    size_t
    NextIntroSelectionIndex(const Address& addr, size_t count) const noexcept;

    runtime::Actor&
    actor() override;

    runtime::Actor*
    owningActor() override;
  };

  using Endpoint_ptr = std::shared_ptr<Endpoint>;

}  // namespace llarp::service
