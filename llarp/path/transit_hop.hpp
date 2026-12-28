#pragma once

#include <llarp/runtime/task.hpp>

#include <llarp/constants/path.hpp>
#include <llarp/path/ihophandler.hpp>
#include <llarp/path/path_types.hpp>
#include <llarp/routing/handler.hpp>
#include <llarp/router_id.hpp>
#include <llarp/util/compare_ptr.hpp>
#include <llarp/util/rotating_bloom_filter.hpp>
#include <llarp/util/thread/queue.hpp>

#include <atomic>
#include <deque>
#include <limits>
#include <memory>
#include <utility>
#include <vector>

namespace llarp
{
  struct LR_CommitRecord;
}  // namespace llarp

namespace llarp::runtime
{
  class Actor;
}  // namespace llarp::runtime

namespace llarp::dht
{
  struct GotIntroMessage;
}  // namespace llarp::dht

namespace llarp::path
{
  struct TransitHopInfo
  {
    TransitHopInfo() = default;
    TransitHopInfo(const RouterID& down, const LR_CommitRecord& record);

    PathID_t txID{}, rxID{};
    RouterID upstream{}, downstream{};

    std::string
    ToString() const;
  };

  bool
  operator==(const TransitHopInfo& lhs, const TransitHopInfo& rhs);

  bool
  operator!=(const TransitHopInfo& lhs, const TransitHopInfo& rhs);

  bool
  operator<(const TransitHopInfo& lhs, const TransitHopInfo& rhs);

  struct PathContext;
  struct TransitHop;

  class TransitWorker
  {
    using Hop_ptr = std::weak_ptr<TransitHop>;
    using Traffic_t = IHopHandler::TrafficEvent_t;
    using SubmitQueue_t = thread::Queue<std::pair<Hop_ptr, Traffic_t>>;

    static constexpr size_t queue_length = 2048;

    thread::Queue<std::pair<Hop_ptr, RelayUpstreamMessage>> m_UpstreamGather;
    thread::Queue<std::pair<Hop_ptr, RelayDownstreamMessage>> m_DownstreamGather;
    std::vector<std::unique_ptr<SubmitQueue_t>> m_UpstreamShards;
    std::vector<std::unique_ptr<SubmitQueue_t>> m_DownstreamShards;
    std::vector<std::jthread> m_Threads;
    std::atomic<size_t> m_NumUpstreamShards{0};
    std::atomic<size_t> m_NumDownstreamShards{0};
    std::atomic<size_t> m_UpstreamInFlight{0};
    std::atomic<size_t> m_DownstreamInFlight{0};
    PathContext& m_PathContext;
    runtime::Actor& m_Actor;
    std::atomic<bool> m_GatherScheduled{false};
    size_t m_UpstreamCursor{0};
    size_t m_DownstreamCursor{0};

    void
    RunUpstream(size_t shard_idx);

    void
    RunDownstream(size_t shard_idx);

    void
    TriggerGather();

    runtime::Task<void>
    GatherLoop();

    runtime::Task<void>
    Gather();

   public:
    explicit TransitWorker(PathContext& ctx, runtime::Actor& actor);
    ~TransitWorker();

    void
    Start(size_t upstream_threads, size_t downstream_threads);
    void
    SubmitUpstream(std::weak_ptr<TransitHop> hop, IHopHandler::TrafficEvent_t ev);
    void
    SubmitDownstream(std::weak_ptr<TransitHop> hop, IHopHandler::TrafficEvent_t ev);
  };

  struct TransitHop : IHopHandler,
                      routing::IMessageHandler,
                      std::enable_shared_from_this<TransitHop>
  {
    friend TransitWorker;
    explicit TransitHop(runtime::Actor& actor);

    runtime::Actor&
    owningActor() const noexcept override;

    TransitHopInfo info{};
    SharedSecret pathKey{};
    ShortHash nonceXOR{};
    llarp_time_t started = 0s;
    // 10 minutes default
    llarp_time_t lifetime = default_lifetime;
    llarp_time_t m_LastActivity = 0s;
    llarp_proto_version_t version;
    bool destroy = false;

    PathID_t
    RXID() const override;

    void
    Stop();

    bool
    operator<(const TransitHop& other) const;

    bool
    IsEndpoint(const RouterID& us) const;

    llarp_time_t
    ExpireTime() const;

    llarp_time_t
    LastRemoteActivityAt() const override;

    runtime::Task<bool>
    HandleLRSM(uint64_t status, std::array<EncryptedFrame, 8>& frames, AbstractRouter* r) override;

    std::string
    ToString() const;

    bool
    Expired(llarp_time_t now) const override;

    bool
    ExpiresSoon(llarp_time_t now, llarp_time_t dlt) const override;

    // send routing message when end of path
    runtime::Task<bool>
    SendRoutingMessage(const routing::IMessage& msg, AbstractRouter* r) override;

    runtime::Task<bool>
    SendRoutingMessageWithFlags(
        const routing::IMessage& msg, AbstractRouter* r, byte_t tunnel_flags) override;

    // handle routing message when end of path
    bool
    HandleRoutingMessage(const routing::IMessage& msg, AbstractRouter* r);

    runtime::Task<bool>
    HandleDataDiscardMessage(const routing::DataDiscardMessage& msg, AbstractRouter* r) override;

    bool
    HandlePathConfirmMessage(AbstractRouter* r);

    runtime::Task<bool>
    HandlePathConfirmMessage(const routing::PathConfirmMessage& msg, AbstractRouter* r) override;
    runtime::Task<bool>
    HandlePathTransferMessage(const routing::PathTransferMessage& msg, AbstractRouter* r) override;
    runtime::Task<bool>
    HandlePathLatencyMessage(const routing::PathLatencyMessage& msg, AbstractRouter* r) override;

    runtime::Task<bool>
    HandleObtainExitMessage(const routing::ObtainExitMessage& msg, AbstractRouter* r) override;

    runtime::Task<bool>
    HandleUpdateExitVerifyMessage(
        const routing::UpdateExitVerifyMessage& msg, AbstractRouter* r) override;

    runtime::Task<bool>
    HandleTransferTrafficMessage(
        const routing::TransferTrafficMessage& msg, AbstractRouter* r) override;

    runtime::Task<bool>
    HandleUpdateExitMessage(const routing::UpdateExitMessage& msg, AbstractRouter* r) override;

    runtime::Task<bool>
    HandleGrantExitMessage(const routing::GrantExitMessage& msg, AbstractRouter* r) override;
    runtime::Task<bool>
    HandleRejectExitMessage(const routing::RejectExitMessage& msg, AbstractRouter* r) override;

    runtime::Task<bool>
    HandleCloseExitMessage(const routing::CloseExitMessage& msg, AbstractRouter* r) override;

    runtime::Task<bool>
    HandleHiddenServiceFrame(const service::ProtocolFrame& frame) override;

    bool
    HandleGotIntroMessage(const dht::GotIntroMessage& msg);

    runtime::Task<bool>
    HandleDHTMessage(const dht::IMessage& msg, AbstractRouter* r) override;

    void
    QueueDestroySelf(AbstractRouter* r);

    runtime::Task<bool>
    HandleUpstream(
        std::vector<byte_t> X, TunnelNonce Y, AbstractRouter* r, uint64_t version) override;
    runtime::Task<bool>
    HandleDownstream(
        std::vector<byte_t> X, TunnelNonce Y, AbstractRouter* r, uint64_t version) override;

    /// Relay message version observed from this path's owner (defaults to legacy v0 until
    /// a v1 upstream relay message is received on an endpoint hop).
    uint64_t
    RelayMessageVersion() const noexcept;

    /// Per-hop replay filter parameters (8 KiB per direction, 16 KiB per TransitHop;
    /// p_gen ~ 9.7e-6 at ReplayFilterMaxItems = 1000).
    static constexpr llarp_time_t ReplayRotateInterval = 10s;
    static constexpr size_t ReplayFilterWords = 512;
    static constexpr size_t ReplayFilterHashes = 7;
    static constexpr size_t ReplayFilterMaxItems = 1000;
    static constexpr size_t MaxPendingUpstreamChunks = 256;

    /// Enqueue an upstream message chunk for ordered single-consumer processing on
    /// owningActor(), preserving per-hop packet order without blocking TransitWorker::Gather().
    /// Must be called on owningActor().
    void
    EnqueueUpstreamChunk(std::vector<RelayUpstreamMessage> msgs, AbstractRouter* r);

   protected:
    runtime::Task<void>
    HandleAllUpstream(std::vector<RelayUpstreamMessage> msgs, AbstractRouter* r) override;

    runtime::Task<void>
    HandleAllDownstream(std::vector<RelayDownstreamMessage> msgs, AbstractRouter* r) override;

   private:
    void
    SetSelfDestruct();

    runtime::Actor& m_Actor;
    std::atomic<uint64_t> m_RelayVersion{RELAY_VERSION_LEGACY};
    static constexpr size_t UnassignedShard = std::numeric_limits<size_t>::max();
    std::atomic<size_t> m_UpstreamShard{UnassignedShard};
    std::atomic<size_t> m_DownstreamShard{UnassignedShard};
    util::RotatingBloomFilter m_UpstreamReplayFilter{
        ReplayRotateInterval, ReplayFilterWords, ReplayFilterHashes, ReplayFilterMaxItems};
    util::RotatingBloomFilter m_DownstreamReplayFilter{
        ReplayRotateInterval, ReplayFilterWords, ReplayFilterHashes, ReplayFilterMaxItems};
    std::deque<std::vector<RelayUpstreamMessage>> m_PendingUpstreamChunks;
    bool m_DrainingUpstream{false};
    uint64_t m_DroppedUpstreamChunks{0};
    llarp_time_t m_LastUpstreamDropWarn{0s};

    runtime::Task<void>
    DrainUpstreamChunks(AbstractRouter* r);
  };
}  // namespace llarp::path

namespace llarp
{
  template <>
  constexpr inline bool IsToStringFormattable<path::TransitHop> = true;
  template <>
  constexpr inline bool IsToStringFormattable<path::TransitHopInfo> = true;
}  // namespace llarp

namespace std
{
  template <>
  struct hash<llarp::path::TransitHopInfo>
  {
    std::size_t
    operator()(llarp::path::TransitHopInfo const& a) const
    {
      hash<llarp::RouterID> RHash{};
      hash<llarp::PathID_t> PHash{};
      return RHash(a.upstream) ^ RHash(a.downstream) ^ PHash(a.txID) ^ PHash(a.rxID);
    }
  };
}  // namespace std
