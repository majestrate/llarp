#pragma once

#include <llarp/constants/path.hpp>
#include <llarp/crypto/encrypted_frame.hpp>
#include <llarp/crypto/types.hpp>
#include <llarp/messages/relay.hpp>
#include <llarp/path/ihophandler.hpp>
#include <llarp/path/path_types.hpp>
#include <llarp/path/pathset.hpp>
#include <llarp/router_contact.hpp>
#include <llarp/router_id.hpp>
#include <llarp/routing/handler.hpp>
#include <llarp/runtime/waiter.hpp>
#include <llarp/service/intro.hpp>
#include <llarp/util/decaying_hashset.hpp>
#include <llarp/util/thread/queue.hpp>

#include <algorithm>
#include <atomic>
#include <deque>
#include <limits>
#include <memory>
#include <unordered_set>
#include <vector>

namespace llarp
{
  struct AbstractRouter;
  struct LR_CommitMessage;
}  // namespace llarp

namespace llarp::runtime
{
  class Actor;
}  // namespace llarp::runtime

namespace llarp::path
{
  struct TransitHop;
  struct TransitHopInfo;

  using TransitHop_ptr = std::shared_ptr<TransitHop>;

  /// configuration for a single hop when building a path
  struct PathHopConfig
  {
    /// path id
    PathID_t txID, rxID;
    // router contact of router
    RouterContact rc;
    // temp public encryption key
    SecretKey commkey;
    /// shared secret at this hop
    SharedSecret shared;
    /// hash of shared secret used for nonce mutation
    ShortHash nonceXOR;
    /// next hop's router id
    RouterID upstream;
    /// nonce for key exchange
    TunnelNonce nonce;
    // lifetime
    llarp_time_t lifetime = default_lifetime;
  };

  bool
  operator<(const PathHopConfig& lhs, const PathHopConfig& rhs);

  struct Path;
  struct PathContext;

  class PathWorker
  {
    using Ptr_t = std::weak_ptr<Path>;
    struct UpstreamItem
    {
      Ptr_t path;
      IHopHandler::TrafficEvent_t ev;
      uint16_t priority = 0;
      uint64_t flow_key = 0;
    };
    using UpstreamSubmitQueue_t = thread::Queue<UpstreamItem>;
    using DownstreamSubmitQueue_t = thread::Queue<std::pair<Ptr_t, IHopHandler::TrafficEvent_t>>;
    thread::Queue<std::pair<Ptr_t, RelayUpstreamMessage>> m_UpstreamGather;
    thread::Queue<std::pair<Ptr_t, RelayDownstreamMessage>> m_DownstreamGather;
    std::vector<std::unique_ptr<UpstreamSubmitQueue_t>> m_UpstreamShards;
    std::vector<std::unique_ptr<DownstreamSubmitQueue_t>> m_DownstreamShards;
    std::vector<std::jthread> m_Workers;
    std::atomic<size_t> m_NumUpstreamShards{0};
    std::atomic<size_t> m_NumDownstreamShards{0};
    std::atomic<size_t> m_UpstreamInFlight{0};
    std::atomic<size_t> m_DownstreamInFlight{0};
    PathContext& m_PathContext;
    runtime::Actor& m_Actor;
    std::atomic<bool> m_WakeupScheduled{false};
    size_t m_UpstreamCursor{0};
    size_t m_DownstreamCursor{0};

    void
    UpstreamWork(size_t shard_idx);

    void
    DownstreamWork(size_t shard_idx);

    void
    TriggerWakeup();

    runtime::Task<void>
    WakeupLoop();

    runtime::Task<void>
    Wakeup();

    static constexpr size_t queue_size = 2048;

   public:
    explicit PathWorker(PathContext&, runtime::Actor& actor);
    ~PathWorker();
    void
    Start(size_t upstream_threads, size_t downstream_threads);
    void
    Stop();
    void
    SubmitUpstream(
        std::weak_ptr<Path> path,
        IHopHandler::TrafficEvent_t ev,
        uint16_t priority = 0,
        uint64_t flow_key = 0);
    void
    SubmitDownstream(std::weak_ptr<Path> path, IHopHandler::TrafficEvent_t ev);
  };

  /// A path we made
  struct Path final : IHopHandler, routing::IMessageHandler, std::enable_shared_from_this<Path>
  {
    friend PathWorker;
    using HopList = std::vector<PathHopConfig>;

    HopList hops;

    std::weak_ptr<PathSet> m_PathSet;

    service::Introduction intro;

    llarp_time_t buildStarted = 0s;

    bool m_GotConfirm = false;

    Path(
        const std::vector<RouterContact>& routers,
        std::weak_ptr<PathSet> parent,
        PathRole startingRoles,
        std::string shortName,
        runtime::Actor& actor);

    ~Path() override;

    runtime::Actor&
    owningActor() const noexcept override;

    PathRole
    Role() const;

    struct Hash
    {
      size_t
      operator()(const Path& p) const;
    };

    /// hash for std::shared_ptr<Path>
    struct Ptr_Hash
    {
      size_t
      operator()(const Path_ptr& p) const;
    };

    /// hash for std::shared_ptr<Path> by path endpoint
    struct Endpoint_Hash
    {
      size_t
      operator()(const Path_ptr& p) const;
    };

    /// comparision for equal endpoints
    struct Endpoint_Equals
    {
      bool
      operator()(const Path_ptr& left, const Path_ptr& right) const;
    };

    /// unordered set of paths with unique endpoints
    using UniqueEndpointSet_t = std::unordered_set<Path_ptr, Endpoint_Hash, Endpoint_Equals>;

    bool
    operator<(const Path& other) const;

    void
    MarkActive(llarp_time_t now);

    /// return true if ALL of the specified roles are supported
    bool
    SupportsAllRoles(PathRole roles) const;

    /// return true if ANY of the specified roles are supported
    bool
    SupportsAnyRoles(PathRole roles) const;

    /// clear role bits
    void
    ClearRoles(PathRole roles);

    PathStatus
    Status() const;

    // handle data in upstream direction
    runtime::Task<bool>
    HandleUpstream(
        std::vector<byte_t> X, TunnelNonce Y, AbstractRouter*, uint64_t version) override;
    // handle data in downstream direction

    runtime::Task<bool>
    HandleDownstream(
        std::vector<byte_t> X, TunnelNonce Y, AbstractRouter*, uint64_t version) override;

    /// True when every hop in this path advertises router version >= 0.13.0 (supports relay v1).
    bool
    SupportsRelayECN() const noexcept;

    /// Relay message version to use when originating upstream messages on this path
    /// (RELAY_VERSION_ECN if SupportsRelayECN(), else RELAY_VERSION_LEGACY).
    uint64_t
    RelayMessageVersion() const noexcept;

    const std::string&
    ShortName() const;

    std::string
    HopsString() const;

    llarp_time_t
    LastRemoteActivityAt() const override;

    runtime::Task<bool>
    HandleLRSM(uint64_t status, std::array<EncryptedFrame, 8>& frames, AbstractRouter* r) override;

    void
    EnterState(PathStatus st, llarp_time_t now);

    llarp_time_t
    ExpireTime() const;

    bool
    ExpiresSoon(llarp_time_t now, llarp_time_t dlt = 5s) const override;

    bool
    Expired(llarp_time_t now) const override;

    bool
    GotConfirm() const noexcept;

    /// build a new path on the same set of hops as us
    /// regenerates keys
    void
    Rebuild();

    runtime::Task<void>
    Tick(llarp_time_t now, AbstractRouter* r);

    /// Encode and pad a routing message off-actor for later SubmitEncodedUpstream().
    static bool
    EncodeRoutingMessage(
        routing::MessageView msg, std::vector<byte_t>& payload, TunnelNonce& nonce);

    /// Submit a pre-encoded routing message directly to the path worker.
    /// Must be called on owningActor().
    bool
    SubmitEncodedUpstream(
        std::vector<byte_t> payload,
        TunnelNonce nonce,
        AbstractRouter* r,
        uint16_t priority = 0,
        uint64_t flow_key = 0);

    static constexpr size_t MaxPendingDownstreamChunks = 256;

    /// Enqueue a downstream message chunk for ordered single-consumer processing on
    /// owningActor(), preserving per-path packet order across interleaved chunks.
    /// Must be called on owningActor().
    void
    EnqueueDownstreamChunk(std::vector<RelayDownstreamMessage> msgs, AbstractRouter* r);

    runtime::Task<bool>
    SendRoutingMessage(routing::MessageView msg, AbstractRouter* r) override;

    runtime::Task<bool>
    SendRoutingMessageWithFlags(
        routing::MessageView msg, AbstractRouter* r, byte_t tunnel_flags) override;

    runtime::Task<bool>
    HandleObtainExitMessage(const routing::ObtainExitMessage& msg, AbstractRouter* r) override;

    runtime::Task<bool>
    HandleUpdateExitVerifyMessage(
        const routing::UpdateExitVerifyMessage& msg, AbstractRouter* r) override;

    runtime::Task<bool>
    HandleTransferTrafficMessage(routing::TransferTrafficMessage& msg, AbstractRouter* r) override;

    runtime::Task<bool>
    HandleUpdateExitMessage(const routing::UpdateExitMessage& msg, AbstractRouter* r) override;

    runtime::Task<bool>
    HandleCloseExitMessage(const routing::CloseExitMessage& msg, AbstractRouter* r) override;
    runtime::Task<bool>
    HandleGrantExitMessage(const routing::GrantExitMessage& msg, AbstractRouter* r) override;
    runtime::Task<bool>
    HandleRejectExitMessage(const routing::RejectExitMessage& msg, AbstractRouter* r) override;

    runtime::Task<bool>
    HandleDataDiscardMessage(const routing::DataDiscardMessage& msg, AbstractRouter* r) override;

    runtime::Task<bool>
    HandlePathConfirmMessage(AbstractRouter* r);

    runtime::Task<bool>
    HandlePathConfirmMessage(const routing::PathConfirmMessage& msg, AbstractRouter* r) override;

    runtime::Task<bool>
    HandlePathLatencyMessage(const routing::PathLatencyMessage& msg, AbstractRouter* r) override;

    runtime::Task<bool>
    HandlePathTransferMessage(const routing::PathTransferMessage& msg, AbstractRouter* r) override;

    runtime::Task<bool>
    HandleHiddenServiceFrame(service::ProtocolFrame&& frame) override;

    bool
    HandleGotIntroMessage(const dht::GotIntroMessage& msg);

    runtime::Task<bool>
    HandleDHTMessage(const dht::Message& msg, AbstractRouter* r) override;

    runtime::Task<bool>
    HandleRoutingMessage(std::span<const byte_t> buf, AbstractRouter* r, byte_t tunnel_flags = 0);

    bool
    IsReady() const;

    // Is this deprecated?
    // nope not deprecated :^DDDD
    PathID_t
    TXID() const;

    RouterID
    Endpoint() const;

    PubKey
    EndpointPubKey() const;

    bool
    IsEndpoint(const RouterID& router, const PathID_t& path) const;

    PathID_t
    RXID() const override;

    RouterID
    Upstream() const;

    std::string
    Name() const;

    /// send exit request and await grant/reject backoff (0s on grant, nullopt on send/path fail)
    runtime::Task<std::optional<llarp_time_t>>
    ObtainExit(routing::ObtainExitMessage msg, AbstractRouter* r);

    runtime::Task<bool>
    SendExitClose(const routing::CloseExitMessage& msg, AbstractRouter* r);

    void
    DecayFilters(llarp_time_t now) override;

    void
    DecayDownstreamFilter(llarp_time_t now) override;

   protected:
    runtime::Task<void>
    HandleAllUpstream(std::vector<RelayUpstreamMessage> msgs, AbstractRouter* r) override;

    runtime::Task<void>
    HandleAllDownstream(std::vector<RelayDownstreamMessage> msgs, AbstractRouter* r) override;

   private:
    runtime::Task<bool>
    SendLatencyMessage(AbstractRouter* r);

    /// resume pending ObtainExit coroutines
    bool
    InformExitResult(std::optional<llarp_time_t> b);

    using ObtainExitResolver = runtime::Resolver<std::optional<llarp_time_t>>;

    std::vector<ObtainExitResolver*> m_ObtainExitResolvers;
    llarp_time_t m_LastRecvMessage = 0s;
    llarp_time_t m_LastLatencyTestTime = 0s;
    uint64_t m_LastLatencyTestID = 0;
    uint64_t m_UpdateExitTX = 0;
    uint64_t m_CloseExitTX = 0;
    uint64_t m_ExitObtainTX = 0;
    PathStatus _status;
    PathRole _role;
    uint64_t m_LastRXRate = 0;
    uint64_t m_RXRate = 0;
    uint64_t m_LastTXRate = 0;
    std::atomic<uint64_t> m_TXRate{0};
    static constexpr size_t UnassignedShard = std::numeric_limits<size_t>::max();
    std::atomic<size_t> m_UpstreamShard{UnassignedShard};
    std::atomic<size_t> m_DownstreamShard{UnassignedShard};
    std::deque<llarp_time_t> m_LatencySamples;
    const std::string m_shortName;
    runtime::Actor& m_Actor;
    std::deque<std::vector<RelayDownstreamMessage>> m_PendingDownstreamChunks;
    bool m_DrainingDownstream{false};
    uint64_t m_DroppedDownstreamChunks{0};
    llarp_time_t m_LastDownstreamDropWarn{0s};
    util::DecayingHashSet<TunnelNonce> m_UpstreamReplayFilter;
    util::DecayingHashSet<TunnelNonce> m_DownstreamReplayFilter;

    runtime::Task<void>
    DrainDownstreamChunks(AbstractRouter* r);
  };
}  // namespace llarp::path

namespace std
{
  template <>
  struct hash<llarp::path::Path>
  {
    size_t
    operator()(const llarp::path::Path& path) const
    {
      constexpr std::hash<llarp::PathID_t> hasher{};
      return hasher(path.RXID()) ^ hasher(path.TXID());
    }
  };
}  // namespace std