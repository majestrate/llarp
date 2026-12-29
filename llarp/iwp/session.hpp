#pragma once

#include <cstdint>
#include <llarp/link/session.hpp>
#include <llarp/iwp/message_buffer.hpp>

#include <concepts>
#include <deque>
#include <limits>
#include <map>
#include <ranges>
#include <set>
#include <span>
#include <unordered_map>

#include <llarp/util/priority_queue.hpp>
#include <llarp/util/replay_filter.hpp>
#include <llarp/util/rotating_bloom_filter.hpp>
#include <llarp/util/thread/queue.hpp>
#include <llarp/runtime/actor.hpp>

namespace llarp::iwp
{
  /// packet crypto overhead size
  static constexpr size_t PacketOverhead = HMACSIZE + TUNNONCESIZE;
  /// creates a packet with plaintext size + wire overhead + random pad
  ILinkSession::Packet_t
  CreatePacket(Command cmd, size_t plainsize, size_t min_pad = 16, size_t pad_variance = 16);

  /// Time how long we try delivery for
  static constexpr std::chrono::milliseconds DeliveryTimeout = 2500ms;
  /// Time how long we wait to receive a message
  static constexpr auto ReceivalTimeout = DeliveryTimeout + 500ms;
  /// How often to ack RX messages
  static constexpr std::chrono::milliseconds ACKResendInterval = 200ms;
  /// How often to retransmit TX fragments
  static constexpr std::chrono::milliseconds TXFlushInterval = 300ms;
  /// How often we send a keepalive
  static constexpr std::chrono::milliseconds PingInterval = 5s;
  /// How long we wait for a session to die with no tx from them
  static constexpr auto SessionAliveTimeout = PingInterval * 5;
  /// Close a ready session early if this many consecutive TX messages time out with no RX
  static constexpr uint32_t MaxConsecutiveTXTimeouts = 3;

  class EncryptWorker;
  class DecryptWorker;
  struct LinkLayer;

  struct Session : ILinkSession, std::enable_shared_from_this<Session>
  {
    friend EncryptWorker;
    friend DecryptWorker;
    friend struct SessionTestPeer;
    using Time_t = std::chrono::milliseconds;

    /// maximum number of messages we can ack in a multiack
    static constexpr std::size_t MaxACKSInMACK = 1024 / sizeof(uint64_t);

    /// outbound session
    Session(LinkLayer* parent, const RouterContact& rc, const AddressInfo& ai);
    /// inbound session
    Session(LinkLayer* parent, const SockAddr& from);

    // Signal the event loop that a pump is needed (idempotent)
    void
    TriggerPump();

    // Does the actual pump
    runtime::Task<void>
    Pump() override;

    runtime::Task<void>
    Tick(llarp_time_t now) override;

    runtime::Task<DeliveryStatus>
    SendMessageBuffer(ILinkSession::Message_t msg, uint16_t priority = 0) override;

    bool
    QueueMessageBuffer(ILinkSession::Message_t& msg, uint16_t priority = 0) override;

    void
    FlushQueuedMessages() override;

    runtime::Task<bool>
    SendMany_LL(std::span<const std::span<const byte_t>> pkts);

    template <std::ranges::input_range Range>
      requires(
          not std::same_as<std::remove_cvref_t<Range>, std::span<const std::span<const byte_t>>>
          and std::convertible_to<std::ranges::range_reference_t<Range>, std::span<const byte_t>>)
    runtime::Task<bool>
    SendMany_LL(Range&& pkts)
    {
      if constexpr (
          std::ranges::contiguous_range<Range>
          and std::
              same_as<std::remove_cv_t<std::ranges::range_value_t<Range>>, std::span<const byte_t>>)
      {
        co_return co_await SendMany_LL(std::span<const std::span<const byte_t>>{pkts});
      }
      else
      {
        std::vector<std::span<const byte_t>> batch;
        if constexpr (std::ranges::sized_range<Range>)
          batch.reserve(std::ranges::size(pkts));
        for (const auto& pkt : pkts)
          batch.emplace_back(pkt);
        co_return co_await SendMany_LL(std::span<const std::span<const byte_t>>{batch});
      }
    }

    runtime::Task<void>
    EncryptAndSend(std::span<const byte_t> data);

    void
    QueueEncryptPacket(std::span<const byte_t> data, bool highPriority = false);

    void
    QueueEncryptPacket(Packet_t&& data, bool highPriority = false);

    runtime::Task<void>
    Start() override;

    runtime::Task<void>
    Close() override;

    runtime::Task<bool> Recv_LL(ILinkSession::Packet_t) override;

    void
    RecvEstablished(ILinkSession::Packet_t data);

    void
    FlushCryptoQueues();

    bool
    TryMarkPlaintextQueued();

    void
    ClearPlaintextQueued();

    bool
    HasPendingPlaintext() const noexcept;

    runtime::Task<bool>
    SendKeepAlive() override;

    bool
    IsEstablished() const override;

    bool
    IsReady() const override;

    bool
    TimedOut(llarp_time_t now) const override;

    PubKey
    GetPubKey() const override;

    const SockAddr&
    GetRemoteEndpoint() const override;

    RouterContact
    GetRemoteRC() const override;

    size_t
    SendQueueBacklog() const override;

    void
    MarkBackpressured() noexcept override;

    void
    ClearBackpressured() noexcept override;

    ILinkLayer*
    GetLinkLayer() const override;

    runtime::Task<bool>
    RenegotiateSession() override;

    bool
    ShouldPing() const override;

    SessionStats
    GetSessionStats() const override;

    bool
    IsInbound() const override;
    runtime::Task<void>
    HandlePlaintext() override;

    runtime::Task<bool>
    HandleLIM(const LinkIntroMessage& msg) override;

    runtime::Task<void>
    TriggerHashGen();

    runtime::Task<void>
    SendMACK();

    void
    QueueMACKs();

    void
    QueueHashedMessage(OutboundMessage& msg);

    struct PlaintextEvent_t
    {
      uint64_t seq = 0;
      Packet_t pkt;
      bool pre_verified = false;
    };

   private:
    enum class State
    {
      /// we have no data recv'd
      Initial,
      /// we are in introduction phase
      Introduction,
      /// we sent our LIM
      LinkIntro,
      /// handshake done and LIM has been obtained
      Ready,
      /// we are closed now
      Closed
    };
    enum class LimState
    {
      Inbound,
      Outbound,
      Reneg,
    };
    static std::string_view
    StateToString(State state);

    /// parent link layer
    LinkLayer* const m_Parent;
    const llarp_time_t m_CreatedAt;
    std::atomic<llarp_time_t::rep> m_LastTX{0};
    llarp_time_t m_LastRX = 0s;
    std::atomic<State> m_State;
    LimState m_LimState{LimState::Outbound};

    llarp::thread::Queue<PlaintextEvent_t> m_PlaintextRecv;

    struct AtomicSessionStats
    {
      std::atomic<uint64_t> currentRateRX{0};
      std::atomic<uint64_t> currentRateTX{0};
      std::atomic<uint64_t> totalPacketsRX{0};
      std::atomic<uint64_t> totalAckedTX{0};
      std::atomic<uint64_t> totalDroppedTX{0};
      std::atomic<uint64_t> totalDroppedRX{0};
      std::atomic<uint64_t> totalDroppedTXPackets{0};
      std::atomic<uint64_t> totalDroppedRXPackets{0};
      std::atomic<uint64_t> totalInFlightTX{0};
      std::atomic<uint64_t> totalRetransmitsTX{0};

      SessionStats
      Snapshot() const noexcept
      {
        return SessionStats{
            .currentRateRX = currentRateRX.load(std::memory_order_relaxed),
            .currentRateTX = currentRateTX.load(std::memory_order_relaxed),
            .totalPacketsRX = totalPacketsRX.load(std::memory_order_relaxed),
            .totalAckedTX = totalAckedTX.load(std::memory_order_relaxed),
            .totalDroppedTX = totalDroppedTX.load(std::memory_order_relaxed),
            .totalDroppedRX = totalDroppedRX.load(std::memory_order_relaxed),
            .totalDroppedTXPackets = totalDroppedTXPackets.load(std::memory_order_relaxed),
            .totalDroppedRXPackets = totalDroppedRXPackets.load(std::memory_order_relaxed),
            .totalInFlightTX = totalInFlightTX.load(std::memory_order_relaxed),
            .totalRetransmitsTX = totalRetransmitsTX.load(std::memory_order_relaxed),
        };
      }
    };

    AtomicSessionStats m_Stats;

    AddressInfo m_ChosenAI;
    /// remote rc
    RouterContact m_RemoteRC;

    // accumulate for periodic rate calculation
    std::atomic<uint64_t> m_TXRate{0};
    uint64_t m_RXRate = 0;

    llarp_time_t m_ResetRatesAt = 0s;
    llarp_time_t m_LastResendScan = 0s;
    uint64_t m_LastLoggedDroppedTX = 0;
    uint64_t m_LastLoggedDroppedRX = 0;
    uint64_t m_LastLoggedRetransmitsTX = 0;

    uint64_t m_TXID = 0;
    bool
    ShouldResetRates(llarp_time_t now) const;

    void
    ResetRates();

    std::unordered_map<uint64_t, InboundMessage> m_RXMsgs;
    std::unordered_map<uint64_t, OutboundMessage> m_TXMsgs;
    std::atomic<size_t> m_TXBacklog{0};
    std::atomic<bool> m_Backpressured{false};
    static constexpr size_t DeferredTXQueueSize = 512;
    static constexpr llarp_time_t PacketReplayRotateInterval = 30s;
    static constexpr size_t PacketReplayNumWords = 4096;
    static constexpr size_t PacketReplayNumHashes = 7;
    static constexpr size_t PacketReplayMaxItems = 5500;

    std::atomic<uint64_t> m_DeferredUDPCount{0};
    std::atomic<bool> m_DeferredDrainScheduled{false};
    thread::Queue<std::vector<Packet_t>> m_DeferredTX;

    void
    UpdateTXBacklog(bool notifyOnDrain) noexcept;

    /// sliding-window replay filter for completed/timed-out rxids
    util::ReplayFilter m_ReplayFilter;
    /// bounded 2-generation Bloom filter rejecting replayed packet nonces/HMAC tags
    util::RotatingBloomFilter m_PacketReplayFilter{
        PacketReplayRotateInterval,
        PacketReplayNumWords,
        PacketReplayNumHashes,
        PacketReplayMaxItems};
    /// rx messages to send in next round of multiacks
    util::descending_priority_queue<uint64_t> m_SendMACKs;

    using CryptoQueue_t = std::vector<Packet_t>;

    /// Extra TX queue slots reserved for priority > 0 (control / return ACK) frames so bulk
    /// saturation cannot force high-priority drops.
    static constexpr size_t MaxPrioritySendQueueHeadroom = 128;

    void
    QueueEncryptBulkMessage(CryptoQueue_t pkts);

    CryptoQueue_t
    TakeBulkCryptoQueue();

    CryptoQueue_t m_EncryptPriorityNext;
    CryptoQueue_t m_EncryptNext;
    std::vector<CryptoQueue_t> m_EncryptBulkMsgs;
    CryptoQueue_t m_DecryptNext;

    std::set<uint64_t> m_ToHash;
    std::vector<ILinkSession::Message_t> m_VerifiedDeliverBatch;

    const SockAddr m_RemoteAddr;
    uint32_t m_ConsecutiveTXTimeouts = 0;

    /// session key
    SharedSecret m_SessionKey;
    /// session token
    AlignedBuffer<24> token;

    PubKey m_ExpectedIdent;
    PubKey m_RemoteOnionKey;

    /// are we inbound session ?
    const bool m_Inbound;
    static constexpr size_t UnassignedShard = std::numeric_limits<size_t>::max();
    std::atomic<size_t> m_EncryptShard{UnassignedShard};
    std::atomic<size_t> m_DecryptShard{UnassignedShard};
    std::atomic_flag m_PlaintextEmpty;
    std::atomic<bool> m_PlaintextQueued{false};
    std::deque<PlaintextEvent_t> m_PlaintextInOrder{};
    std::map<uint64_t, Packet_t> m_PlaintextQueue{};
    bool m_HasQueuedTX{false};
    std::atomic_flag m_SentClosed;

    template <typename Iter_t>
    void
    maybe_queue_verify(Iter_t itr);

    runtime::Task<bool>
    HandleGotIntro(Packet_t pkt);

    runtime::Task<bool>
    HandleGotIntroAck(Packet_t pkt);

    bool
    HandleCreateSessionRequest(Packet_t pkt);

    void
    HandleSessionData(Packet_t pkt);

    bool
    DecryptMessageInPlace(Packet_t& pkt);

    bool
    DecryptMessageInPlace(Packet_t& pkt, llarp_time_t now);

    runtime::Task<void>
    GenerateAndSendIntro();

    runtime::Task<void>
    HandleInboundLIM(LinkIntroMessage msg);

    runtime::Task<void>
    HandleOutboundLIM(LinkIntroMessage msg);

    runtime::Task<void>
    HandleRenegLIM(LinkIntroMessage msg);

    runtime::Task<DeliveryStatus>
    SendOurLIM();

    runtime::Task<void>
    SendOurLIMDetached();

    void
    HandleXMIT(const Packet_t& msg, bool pre_verified, llarp_time_t now);

    void
    HandleDATA(const Packet_t& msg, llarp_time_t now);

    void
    HandleACKS(const Packet_t& msg, llarp_time_t now);

    void
    HandleNACK(const Packet_t& msg, llarp_time_t now);

    void
    HandlePING(const Packet_t& msg);

    runtime::Task<void>
    HandleCLOS(const Packet_t& msg);

    void
    HandleMACK(const Packet_t& msg);
  };

}  // namespace llarp::iwp
