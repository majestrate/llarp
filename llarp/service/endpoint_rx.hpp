#pragma once

#include <llarp/runtime/actor.hpp>
#include <llarp/service/endpoint_types.hpp>
#include <llarp/util/thread/queue.hpp>

#include <atomic>
#include <cstddef>
#include <functional>
#include <memory>

namespace llarp::service
{
  /// Owns inbound traffic and received-event queues, drain cursor, and coalesced
  /// flush scheduling for an Endpoint.
  struct EndpointRX
  {
    using VoidCallback = std::function<void()>;

    RecvPacketQueue_t inboundTrafficQueue{2048};
    thread::Queue<RecvDataEvent> recvQueue{2048};
    size_t inboundDrainCursor{0};
    std::atomic<bool> recvFlushScheduled{false};

    EndpointRX();

    void
    QueueRecvData(
        RecvDataEvent ev,
        runtime::Actor& actor,
        const std::weak_ptr<void>& weakKeepalive,
        const VoidCallback& onFlush);

    void
    TriggerRecvFlush(
        runtime::Actor& actor,
        const std::weak_ptr<void>& weakKeepalive,
        const VoidCallback& onFlush);

    void
    FlushRecvData();
  };

}  // namespace llarp::service
