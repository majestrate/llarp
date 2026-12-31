#pragma once

#include <llarp/messages/relay.hpp>
#include <llarp/router/i_outbound_message_handler.hpp>

#include <llarp/ev/ev.hpp>
#include <llarp/link/server.hpp>
#include <llarp/link/session.hpp>
#include <llarp/runtime/actor.hpp>
#include <llarp/runtime/waiter.hpp>
#include <llarp/util/codel.hpp>
#include <llarp/util/thread/queue.hpp>
#include <llarp/util/decaying_hashset.hpp>
#include <llarp/path/path_types.hpp>
#include <llarp/util/priority_queue.hpp>
#include <llarp/router_id.hpp>

#include <atomic>
#include <deque>
#include <memory>
#include <unordered_map>
#include <unordered_set>
#include <utility>
#include <vector>

namespace llarp
{
  struct AbstractRouter;
  enum class SessionResult;

  struct OutboundMessageHandler final : public IOutboundMessageHandler
  {
   public:
    ~OutboundMessageHandler() override = default;

    OutboundMessageHandler(size_t maxQueueSize = MAX_OUTBOUND_QUEUE_SIZE);

    /* Called to queue a message to be sent to a router.
     *
     * If there is no session with the destination router, the message is added to a
     * pending session queue for that router.  If there is no pending session to that
     * router, one is created.
     *
     * If there is a session to the destination router, the message is placed on the shared
     * outbound message queue to be processed on Pump().
     *
     * When this class' Pump() is called, that queue is emptied and the messages there
     * are placed in their paths' respective individual queues.
     *
     * Encodes the message synchronously before returning the coroutine task, and
     * completes with the resulting SendStatus.
     */
    runtime::Task<SendStatus>
    QueueMessage(const RouterID& remote, const LinkMessageView& msg) override EXCLUDES(_mutex);

    runtime::Task<bool>
    QueueMessageNoWait(const RouterID& remote, const LinkMessageView& msg) override
        EXCLUDES(_mutex);

    runtime::Task<bool>
    QueueMessagesNoWait(const RouterID& remote, std::span<const LinkMessageView> msgs) override
        EXCLUDES(_mutex);

    /* Called when pumping output queues, typically scheduled via a call to Router::TriggerPump().
     *
     * Processes messages on the shared message queue into their paths' respective
     * individual queues.
     *
     * Removes the individual queues for paths which have died / expired, as informed by
     * QueueRemoveEmptyPath.
     *
     * Sends all routing messages that have been queued, indicated by pathid 0 when queued.
     * Sends messages from path queues until all are empty or a set cap has been reached.
     */
    runtime::Task<void>
    Pump() override;

    void
    TriggerPump() override;

    /* Called from outside this class to inform it that a path has died / expired
     * and its queue should be discarded.
     */
    runtime::Task<void>
    RemovePath(PathID_t pathid) override;

    void
    Init(AbstractRouter* router, runtime::Actor* shared_actor = nullptr);

    void
    InvalidateSessionCache(const RouterID& remote);

    void
    startActor();

    void
    stopActor();

    runtime::Actor&
    actor();

    OutboundQueueStats
    GetQueueStats() const override;

   private:
    using SendResolver = runtime::Resolver<SendStatus>;

    /* A message that has been queued for sending, but not yet
     * processed into an individual path's message queue.
     */
    struct MessageQueueEntry
    {
      uint16_t priority;
      uint32_t encodedSize = 0;
      uint64_t seqno = 0;
      std::vector<byte_t> message;
      /// Unencoded relay v1 message retained until dequeue so ECN flags are read via Flags()
      /// and updated on the nonce without patching or dereferencing encoded bytes.
      std::optional<std::variant<RelayUpstreamMessage, RelayDownstreamMessage>> relayECNMsg;
      SendResolver* resolver = nullptr;
      PathID_t pathid;
      uint64_t flowKey = 0;
      RouterID router;
      LinkLayer_ptr link;
      util::CoDelState::TimePoint enqueuedAt{};

      bool
      operator>(const MessageQueueEntry& other) const;
    };

    struct QueueKey
    {
      PathID_t pathid{};
      uint64_t flowKey{0};

      bool
      operator==(const QueueKey& other) const noexcept = default;
    };

    struct QueueKeyHash
    {
      size_t
      operator()(const QueueKey& key) const noexcept;
    };

    struct MessageQueueStats
    {
      std::atomic<uint64_t> queued{0};
      std::atomic<uint64_t> dropped{0};
      std::atomic<uint64_t> tailDropped{0};
      std::atomic<uint64_t> codelDropped{0};
      std::atomic<uint64_t> codelEcnMarked{0};
      std::atomic<uint64_t> codelEcnEmitted{0};
      std::atomic<uint64_t> codelEcnSuppressed{0};
      std::atomic<uint64_t> sent{0};
      std::atomic<uint64_t> backpressureStalls{0};
      std::atomic<uint64_t> smallPacketProtected{0};
      std::atomic<uint32_t> queueWatermark{0};
      std::atomic<uint32_t> perTickMax{0};
      std::atomic<uint32_t> numTicks{0};

      OutboundQueueStats
      Snapshot() const noexcept;
    };

    using MessageQueue = util::descending_priority_queue<MessageQueueEntry>;

    /// Two-lane message queue: O(1) FIFO deque for bulk priority-0 relay frames (with rare
    /// out-of-order seqno insertion fallback) and a min-heap for priority > 0 control/ACK frames.
    struct FastMessageQueue
    {
      std::deque<MessageQueueEntry> bulk;
      MessageQueue priority;

      bool
      empty() const noexcept;

      size_t
      size() const noexcept;

      void
      push(MessageQueueEntry entry);

      const MessageQueueEntry&
      top() const noexcept;

      MessageQueueEntry
      pop_move();

      void
      clear();
    };

    struct PathLoadState
    {
      RouterID peer{};
      double bytes{0.0};
      util::CoDelState::TimePoint lastUpdate{};
    };

    struct PathQueueState
    {
      FastMessageQueue queue;
      util::CoDelState codel;
      util::TunnelCEMixer ceMixer;
      size_t deficit{0};
      PathLoadState load;
      bool inRoundRobin{false};
    };

    struct PeerBatch
    {
      LinkLayer_ptr link;
      std::vector<ILinkLayer::OutboundMessageItem> items;
    };

    struct PeerDispatchState
    {
      std::atomic<size_t> pending{0};
      std::atomic<bool> deferred{false};
    };

    /* If a session is not yet created with the destination router for a message,
     * a special queue is created for that router and an attempt is made to
     * establish a session.  When this establish attempt concludes, either
     * the messages are then sent to that router immediately, on success, or
     * the messages are dropped and their send waiters are resolved with
     * the appropriate send status.
     */
    runtime::Task<void>
    QueueSessionCreation(RouterID remote);

    bool
    EncodeBuffer(const LinkMessageView& msg, std::span<byte_t>& buf);

    bool
    EncodeEntry(MessageQueueEntry& entry, const LinkMessageView& msg, std::span<byte_t> scratch);

    bool
    FinalizeEntry(MessageQueueEntry& entry);

    /* sends the message along to the link layer, and hopefully out to the network */
    runtime::Task<void>
    Send(MessageQueueEntry ent);

    runtime::Task<void>
    SendBatchNoWait(
        RouterID remote,
        LinkLayer_ptr link,
        std::vector<ILinkLayer::OutboundMessageItem> batch,
        size_t reserved,
        std::shared_ptr<PeerDispatchState> dispatchState);

    runtime::Task<SendStatus>
    SendAsync(
        RouterID router, LinkLayer_ptr link, ILinkSession::Message_t message, uint16_t priority);

    runtime::Task<void>
    RunScheduledPump(bool called_on_actor);

    runtime::Task<void>
    PumpAsync();

    void
    PumpImpl();

    void
    ClearActorState();

    runtime::Task<void>
    RefreshSessionCache(RouterID remote);

    bool
    EnqueueIntoPathQueue(MessageQueueEntry entry);

    /* queues a message to the shared outbound message queue.
     *
     * If the queue is full, the message is dropped and the message's status
     * waiter is resolved with a congestion status.
     *
     * When this class' Pump() is called, that queue is emptied and the messages there
     * are placed in their paths' respective individual queues.
     */
    bool
    QueueOutboundMessage(MessageQueueEntry entry);

    /// Finish queueing a message that has already been encoded.
    runtime::Task<SendStatus>
    QueueEncodedMessage(MessageQueueEntry ent);

    /// Finish queueing an already-encoded message without awaiting link delivery.
    runtime::Task<bool>
    QueueEncodedMessageNoWait(MessageQueueEntry ent);

    /// Finish queueing a batch of already-encoded messages for the same remote router.
    runtime::Task<bool>
    QueueEncodedMessagesNoWait(RouterID remote, std::vector<MessageQueueEntry> entries);

    /* Processes messages on the shared message queue into their paths' respective
     * individual queues.
     */
    void
    ProcessOutboundQueue();

    /*
     * Sends routing messages that have been queued, indicated by pathid 0 when queued.
     *
     * Sends messages from path queues until all are empty or a set cap has been reached.
     * This will send one message from each queue in a round-robin fashion such that they
     * all have roughly equal access to bandwidth.  A notion of priority may be introduced
     * at a later time, but for now only routing messages get priority.
     *
     * Returns true if there is more to send (i.e. we hit the limit before emptying all path
     * queues), false if all queues were drained.
     */
    bool
    SendRoundRobin();

    /* Invoked when an outbound session establish attempt has concluded.
     *
     * If the outbound session was successfully created, sends any messages queued
     * for that destination along to it.
     *
     * If the session was unsuccessful, invokes the send status callbacks of those
     * queued messages and drops them.
     */
    void
    FinalizeSessionRequest(const RouterID& router, SendStatus status) EXCLUDES(_mutex);

    mutable util::Mutex _mutex;  // protects pendingSessionMessageQueues

    llarp::thread::Queue<MessageQueueEntry> outboundQueue;
    llarp::util::DecayingHashSet<PathID_t> recentlyRemovedPaths;

    std::unordered_map<RouterID, MessageQueue> pendingSessionMessageQueues GUARDED_BY(_mutex);

    FastMessageQueue m_RoutingQueue;
    std::unordered_map<QueueKey, PathQueueState, QueueKeyHash> m_PathQueues;

    static void
    DecayPathLoad(PathLoadState& state, util::CoDelState::TimePoint now) noexcept;

    std::deque<QueueKey> roundRobinOrder;

    struct CachedSession
    {
      LinkLayer_ptr link;
      std::optional<bool> is_client;
      std::vector<std::weak_ptr<ILinkSession>> sessions;
    };
    std::unordered_map<RouterID, CachedSession> m_SessionCache;
    std::unordered_set<RouterID> m_RefreshingSessions;
    std::unordered_map<RouterID, util::CoDelState::TimePoint> m_SessionRefreshRetryAt;
    std::unordered_map<RouterID, std::shared_ptr<PeerDispatchState>> m_PeerDispatchState;

    // Tick-scoped scratch containers reused across SendRoundRobin() calls (cleared each tick).
    struct TickScratch
    {
      std::unordered_map<RouterID, PeerBatch> noWaitBatches;
      std::unordered_map<RouterID, size_t> peerInflight;
      std::unordered_set<RouterID> stalledPeers;
      std::unordered_map<RouterID, size_t> peerBlockedLimit;
      std::unordered_map<RouterID, size_t> peerActiveCount;
      std::unordered_map<RouterID, double> peerActiveLoad;
      std::unordered_map<QueueKey, RouterID, QueueKeyHash> activePathPeer;
      std::unordered_map<QueueKey, size_t, QueueKeyHash> underShareBurstUsed;
      std::unordered_map<RouterID, std::vector<std::shared_ptr<ILinkSession>>> liveSessions;

      void
      clear() noexcept;
    };
    TickScratch m_TickScratch;

    struct StatsLogState
    {
      util::CoDelState::TimePoint lastLogAt{};
      uint64_t dropped{0};
      uint64_t tailDropped{0};
      uint64_t codelDropped{0};
      uint64_t codelEcnMarked{0};
      uint64_t codelEcnEmitted{0};
      uint64_t codelEcnSuppressed{0};
      uint64_t backpressureStalls{0};
      uint64_t smallPacketProtected{0};

      bool
      MaybeUpdate(const OutboundQueueStats& stats, util::CoDelState::TimePoint now);
    };

    MessageQueueStats m_queueStats;
    StatsLogState m_StatsLog;
    util::ContentionKiller m_Killer;
    AbstractRouter* _router;
    std::atomic<uint64_t> m_NextSeqNo{0};

    runtime::Actor m_Actor;
    runtime::Actor* m_ActorPtr{&m_Actor};

    bool removedSomePaths{false};
    std::atomic<bool> m_PumpDirty{false};
    std::atomic<bool> m_PumpScheduled{false};
  };

}  // namespace llarp
