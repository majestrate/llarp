#pragma once

#include <llarp/crypto/types.hpp>
#include <llarp/ev/ev.hpp>
#include <llarp/path/path.hpp>
#include <llarp/path/path_types.hpp>
#include <llarp/runtime/actor.hpp>
#include <llarp/runtime/task.hpp>
#include <llarp/service/convotag.hpp>
#include <llarp/util/thread/ordered_completion_queue.hpp>
#include <llarp/util/types.hpp>

#include <cstddef>
#include <functional>
#include <memory>
#include <unordered_map>
#include <vector>

namespace llarp::service
{
  struct ProtocolMessage;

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

  /// Per-Endpoint ordered crypto completion pipeline for inbound decrypted frames
  /// and outbound encrypted ACK/data batches.
  ///
  /// Ticket allocation, completion, and drop are lock-free and safe from worker threads.
  /// Drain, pruning, erasure, and retry scheduling run on the owning Endpoint actor.
  struct CryptoPipeline
  {
    static constexpr size_t MaxInFlightSendBatchesPerConvo = 8;
    static constexpr size_t MaxInFlightAckBatchesPerConvo = 8;

    using RecvCallback = std::function<void(OrderedRecvBatch&&)>;
    using SendCallback = std::function<void(EncodedSendBatch&&)>;
    using VoidCallback = std::function<void()>;
    using KeepAliveFn = std::function<std::shared_ptr<void>()>;
    using LoopFn = std::function<EventLoop_ptr()>;

    thread::KeyedOrderedCompletionQueue<ConvoTag, OrderedRecvBatch> recv;
    thread::KeyedOrderedCompletionQueue<ConvoTag, EncodedSendBatch> ackSend;
    thread::KeyedOrderedCompletionQueue<ConvoTag, EncodedSendBatch> send;
    std::unordered_map<ConvoTag, size_t> inFlightAckBatches;
    std::unordered_map<ConvoTag, size_t> inFlightSendBatches;
    bool recvRetryArmed{false};
    bool sendRetryArmed{false};

    void
    PruneKeys(const std::function<bool(const ConvoTag&)>& keep);

    void
    EraseKey(const ConvoTag& tag);

    bool
    HasStalledRecvGap() const noexcept;

    bool
    HasStalledSendGap() const noexcept;

    bool
    CanSendAck(const ConvoTag& tag);

    bool
    CanSendData(const ConvoTag& tag);

    size_t&
    InFlightCount(const ConvoTag& tag, bool isAck);

    void
    DecrementInFlight(const ConvoTag& tag, bool isAck);

    thread::KeyedTicket
    AllocateRecvTicket(const ConvoTag& tag);

    thread::KeyedTicket
    AllocateSendTicket(const ConvoTag& tag, bool isAck);

    void
    EnqueueRecv(
        const ConvoTag& tag,
        thread::KeyedTicket ticket,
        OrderedRecvBatch batch,
        const VoidCallback& scheduleFlush);

    void
    DropRecv(const ConvoTag& tag, thread::KeyedTicket ticket, const VoidCallback& scheduleFlush);

    void
    CompleteSend(
        const ConvoTag& tag,
        thread::KeyedTicket ticket,
        EncodedSendBatch batch,
        bool isAck,
        const VoidCallback& scheduleFlush);

    void
    TriggerRecvFlush(
        runtime::Actor& actor,
        const std::weak_ptr<void>& weakKeepalive,
        const LoopFn& getLoop,
        const RecvCallback& deliver);

    void
    FlushRecv(
        runtime::Actor& actor,
        const KeepAliveFn& getKeepalive,
        const LoopFn& getLoop,
        const RecvCallback& deliver);

    void
    TriggerSendFlush(
        runtime::Actor& actor,
        const std::weak_ptr<void>& weakKeepalive,
        const LoopFn& getLoop,
        const SendCallback& deliver,
        const VoidCallback& onFreedInFlight);

    void
    FlushSend(
        runtime::Actor& actor,
        const KeepAliveFn& getKeepalive,
        const LoopFn& getLoop,
        const SendCallback& deliver,
        const VoidCallback& onFreedInFlight);

   private:
    runtime::Task<void>
    RetryRecvAfter(
        llarp_time_t delay,
        runtime::Actor& actor,
        EventLoop_ptr loop,
        std::shared_ptr<void> keepalive,
        LoopFn getLoop,
        RecvCallback deliver);

    runtime::Task<void>
    RetrySendAfter(
        llarp_time_t delay,
        runtime::Actor& actor,
        EventLoop_ptr loop,
        std::shared_ptr<void> keepalive,
        LoopFn getLoop,
        SendCallback deliver,
        VoidCallback onFreedInFlight);
  };

}  // namespace llarp::service
