#pragma once

#include <llarp/service/endpoint_types.hpp>
#include <llarp/service/protocol_type.hpp>
#include <llarp/util/thread/queue.hpp>
#include <llarp/util/types.hpp>

#include <atomic>
#include <cstddef>
#include <cstdint>
#include <functional>
#include <memory>
#include <string_view>
#include <vector>

namespace llarp::runtime
{
  class Actor;
}  // namespace llarp::runtime

namespace llarp::service
{
  struct ConvoTag;
  /// Owns inbound traffic and received-event queues, drain cursor, and coalesced
  /// flush scheduling for an Endpoint.
  struct EndpointRX
  {
    using VoidCallback = std::function<void()>;
    using HandleInboundFn =
        std::function<bool(const ConvoTag&, std::vector<byte_t>&&, ProtocolType, uint64_t)>;
    using ConvoRXFn = std::function<void(const ConvoTag&)>;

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

    void
    PumpInbound(
        std::string_view endpointName,
        const HandleInboundFn& handleInbound,
        const ConvoRXFn& onConvoRX);
  };

}  // namespace llarp::service
