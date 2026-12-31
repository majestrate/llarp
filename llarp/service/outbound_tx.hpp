#pragma once

#include <llarp/path/path.hpp>
#include <llarp/runtime/task.hpp>
#include <llarp/service/convotag.hpp>
#include <llarp/service/protocol_type.hpp>
#include <llarp/util/buffer.hpp>
#include <llarp/util/thread/ordered_completion_queue.hpp>
#include <llarp/util/thread/queue.hpp>
#include <llarp/util/time.hpp>
#include <llarp/util/types.hpp>

#include <atomic>
#include <cstddef>
#include <cstdint>
#include <deque>
#include <functional>
#include <memory>
#include <span>
#include <unordered_map>
#include <utility>
#include <vector>

namespace llarp
{
  struct AbstractRouter;
  struct RouterID;
}  // namespace llarp

namespace llarp::path
{
  struct PathSet;
}  // namespace llarp::path

namespace llarp::routing
{
  struct PathTransferMessage;
}  // namespace llarp::routing

namespace llarp::runtime
{
  class Actor;
}  // namespace llarp::runtime

namespace llarp::service
{
  struct Address;
  struct Endpoint;
  struct IDataHandler;
  struct Identity;
  struct Introduction;
  struct ProtocolFrame;
  struct ProtocolMessage;

  /// Non-virtual outbound TX pipeline owning the raw upstream frame queue,
  /// deferred packet write queues, and ordered ACK/data crypto completion queues.
  struct OutboundTX
  {
    using Msg_ptr = std::shared_ptr<routing::PathTransferMessage>;
    using SendEvent_t = std::pair<Msg_ptr, path::Path_ptr>;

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

    struct Hooks
    {
      std::function<std::shared_ptr<void>()> selfRef;
      std::function<std::weak_ptr<void>()> weakRef;
      std::function<bool()> introGenerated;
      std::function<bool()> introSent;
      std::function<void(const RouterID&)> shiftIntroRouter;
      std::function<void(std::span<const byte_t>, ProtocolType)> asyncGenIntro;
      std::function<llarp_time_t()> remoteIntroLatency;
      std::function<void()> sendWriteQueues;
    };

    OutboundTX(path::PathSet& send, Endpoint& ep, Hooks hooks);
    ~OutboundTX() = default;

    /// Queue a fully encrypted hidden service frame via `path`.
    bool
    Send(std::shared_ptr<ProtocolFrame> f, path::Path_ptr path, const PathID_t& destPath);

    /// Flush upstream traffic on the endpoint actor.
    void
    FlushUpstream();

    /// Flush upstream traffic inline on the endpoint actor.
    runtime::Task<void>
    FlushUpstreamAsync();

    void
    AsyncEncryptAndSendTo(
        std::vector<std::vector<byte_t>> payloads,
        ProtocolType t,
        const Address& remoteAddr,
        const Introduction& remoteIntro,
        const ConvoTag& convoTag,
        bool& markedBad);

    void
    EnqueuePacket(std::vector<byte_t>&& buf, ProtocolType t);

    std::unordered_map<ProtocolType, std::vector<std::vector<byte_t>>>
    TakeWriteQueues();

    void
    TickOrderedSend();

    path::PathSet& m_PathSet;
    IDataHandler& m_DataHandler;
    Endpoint& m_Endpoint;
    std::atomic<uint64_t> sequenceNo{0};
    llarp_time_t lastGoodSend = 0s;
    llarp_time_t estimatedRTT = 0s;
    thread::Queue<SendEvent_t> m_SendQueue;

   private:
    Hooks m_Hooks;
    thread::OrderedCompletionQueue<std::vector<EncodedSendEvent>> m_OrderedAckSend;
    thread::OrderedCompletionQueue<std::vector<EncodedSendEvent>> m_OrderedSend;
    bool m_OrderedSendRetryArmed{false};
    std::unordered_map<ProtocolType, std::vector<std::vector<byte_t>>> m_WriteQueues;
    std::atomic<bool> m_SendScheduled{false};

    void
    EncryptAndSendTo(
        std::vector<std::vector<byte_t>> datas,
        ProtocolType t,
        const Introduction& remoteIntro,
        const ConvoTag& convoTag,
        bool& markedBad);

    runtime::Task<void>
    FlushBatch(
        std::shared_ptr<void> selfRef,
        std::shared_ptr<path::PathSet> epRef,
        std::vector<SendEvent_t> items);

    runtime::Task<void>
    EncryptAndSendAsync(
        std::shared_ptr<void> selfRef,
        std::shared_ptr<path::PathSet> epRef,
        uint64_t ticket,
        uint64_t firstSeqNo,
        PathID_t destPath,
        ConvoTag tag,
        Introduction introReply,
        std::deque<ProtocolMessage> msgs,
        SharedSecret shared,
        path::Path_ptr path,
        Identity ident,
        uint16_t priority,
        bool isAck);

    void
    TriggerOrderedSendFlush(std::shared_ptr<void> selfRef);

    void
    FlushOrderedSend();

    void
    DrainOrderedSendBatch(
        AbstractRouter* r,
        runtime::Actor& epActor,
        llarp_time_t& rttRMS,
        size_t& num,
        std::vector<EncodedSendEvent>&& batch);

    runtime::Task<void>
    RetryOrderedSendAfter(
        std::shared_ptr<void> selfRef, std::shared_ptr<path::PathSet> epRef, llarp_time_t delay);
  };

}  // namespace llarp::service
