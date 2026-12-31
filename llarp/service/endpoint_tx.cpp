#include <llarp/service/endpoint_tx.hpp>

#include <llarp/path/path.hpp>
#include <llarp/routing/path_transfer_message.hpp>
#include <llarp/runtime/actor.hpp>
#include <llarp/runtime/task.hpp>
#include <llarp/util/fair_queue.hpp>
#include <llarp/util/logging.hpp>

#include <utility>
#include <vector>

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

  runtime::Task<void>
  EndpointTX::PumpSendQueue(
      runtime::Actor& actor,
      AbstractRouter* router,
      const RecordOverheadFn& onRecordOverhead,
      const ConvoTXFn& onConvoTX)
  {
    // Send queue flush: preserve sequence ordering within each conversation while
    // interleaving round-robin across conversations.
    auto pendingSends = sendQueue.drain();
    for (const auto& item : pendingSends)
      onRecordOverhead(*item.first);
    std::vector<ConvoTag> sentTags;
    auto orderedSends = util::OrderRoundRobinByFlow(
        std::move(pendingSends),
        sendDrainCursor,
        [](const SendEvent_t& e) { return e.first->T.T; },
        [](const SendEvent_t& a, const SendEvent_t& b) { return a.first->S < b.first->S; });
    if (not orderedSends.empty())
    {
      for (auto& item : orderedSends)
      {
        auto& path = item.second;
        auto& msg = item.first;
        auto& path_actor = path->owningActor();
        bool ran = false;
        const bool sent =
            co_await path_actor.invoke([router, &ran, &msg, &path]() -> runtime::Task<bool> {
              ran = true;
              msg->S = path->NextSeqNo();
              co_return co_await path->SendRoutingMessage(*msg, router);
            });
        if (not ran)
          co_return;
        if (sent)
          sentTags.push_back(msg->T.T);
      }
      co_await actor.invoke([&onConvoTX, &sentTags]() {
        for (const auto& tag : sentTags)
          onConvoTX(tag);
      });
    }
  }

}  // namespace llarp::service
