#include <llarp/service/endpoint_tx.hpp>

#include <llarp/runtime/task.hpp>
#include <llarp/util/logging.hpp>

namespace llarp::service
{
  static auto logcat = log::Cat("endpoint");

  bool
  EndpointTX::HasPendingOutboundFlush(const Address& remote) const
  {
    return pendingOutboundFlushes.contains(remote);
  }

  void
  EndpointTX::TriggerTrafficFlush(
      runtime::Actor& actor, const std::weak_ptr<void>& weakKeepalive, const VoidCallback& onFlush)
  {
    if (not trafficFlushScheduled.exchange(true, std::memory_order_acq_rel))
    {
      actor.dispatch([this, &actor, weak = weakKeepalive, onFlush]() -> runtime::Task<void> {
        auto keepalive = weak.lock();
        if (not keepalive)
          co_return;
        if (not co_await actor.defer())
          co_return;
        trafficFlushScheduled.store(false, std::memory_order_release);
        onFlush();
      });
    }
  }

  void
  EndpointTX::LogDropStatsIfChanged(std::string_view endpointName)
  {
    if (pendingTrafficDrops != lastLoggedPendingTrafficDrops)
    {
      lastLoggedPendingTrafficDrops = pendingTrafficDrops;
      log::info(logcat, "[EP_STATS] name={} pending_drops={}", endpointName, pendingTrafficDrops);
    }
  }

}  // namespace llarp::service
