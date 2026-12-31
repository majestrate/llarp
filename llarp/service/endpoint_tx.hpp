#pragma once

#include <llarp/runtime/task.hpp>
#include <llarp/service/address.hpp>
#include <llarp/service/endpoint_types.hpp>

#include <atomic>
#include <cstddef>
#include <cstdint>
#include <functional>
#include <memory>
#include <string_view>
#include <unordered_set>

namespace llarp
{
  struct AbstractRouter;
}  // namespace llarp

namespace llarp::runtime
{
  class Actor;
}  // namespace llarp::runtime

namespace llarp::service
{
  struct ConvoTag;
  /// Owns outbound send queues, per-remote pending traffic buffers, flush coalescing,
  /// DRR drain cursors, and drop accounting for an Endpoint.
  struct EndpointTX
  {
    static constexpr size_t MaxPendingDataPacketsPerRemote = 512;
    static constexpr size_t MaxPendingAckPacketsPerRemote = 256;

    using VoidCallback = std::function<void()>;
    using RecordOverheadFn = std::function<void(const routing::PathTransferMessage&)>;
    using ConvoTXFn = std::function<void(const ConvoTag&)>;

    SendMessageQueue_t sendQueue{2048};
    PendingTraffic pendingTraffic;
    std::unordered_set<Address> pendingOutboundFlushes;
    size_t sendDrainCursor{0};
    size_t pendingFlushCursor{0};
    uint64_t pendingTrafficDrops{0};
    uint64_t lastLoggedPendingTrafficDrops{0};
    std::atomic<bool> trafficFlushScheduled{false};

    bool
    HasPendingOutboundFlush(const Address& remote) const;

    void
    TriggerTrafficFlush(
        runtime::Actor& actor,
        const std::weak_ptr<void>& weakKeepalive,
        const VoidCallback& onFlush);

    void
    LogDropStatsIfChanged(std::string_view endpointName);

    runtime::Task<void>
    PumpSendQueue(
        runtime::Actor& actor,
        AbstractRouter* router,
        const RecordOverheadFn& onRecordOverhead,
        const ConvoTXFn& onConvoTX);
  };

}  // namespace llarp::service
