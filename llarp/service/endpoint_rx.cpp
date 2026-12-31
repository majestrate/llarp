#include <llarp/service/endpoint_rx.hpp>

#include <llarp/runtime/actor.hpp>
#include <llarp/runtime/task.hpp>
#include <llarp/service/protocol.hpp>
#include <llarp/util/fair_queue.hpp>
#include <llarp/util/logging.hpp>

#include <utility>

namespace llarp::service
{
  static auto logcat = log::Cat("endpoint");
  EndpointRX::EndpointRX()
  {
    recvQueue.enable();
  }

  void
  EndpointRX::QueueRecvData(
      RecvDataEvent ev,
      runtime::Actor& actor,
      const std::weak_ptr<void>& weakKeepalive,
      const VoidCallback& onFlush)
  {
    recvQueue.tryPushBack(std::move(ev));
    TriggerRecvFlush(actor, weakKeepalive, onFlush);
  }

  void
  EndpointRX::TriggerRecvFlush(
      runtime::Actor& actor, const std::weak_ptr<void>& weakKeepalive, const VoidCallback& onFlush)
  {
    if (not recvFlushScheduled.exchange(true, std::memory_order_acq_rel))
    {
      actor.dispatch([this, &actor, weak = weakKeepalive, onFlush]() -> runtime::Task<void> {
        auto keepalive = weak.lock();
        if (not keepalive)
          co_return;
        if (not co_await actor.defer())
          co_return;
        recvFlushScheduled.store(false, std::memory_order_release);
        onFlush();
      });
    }
  }

  void
  EndpointRX::FlushRecvData()
  {
    while (auto maybe = recvQueue.tryPopFront())
    {
      auto& ev = *maybe;
      if (not ev.msg or not ev.fromPath)
        continue;
      ProtocolMessage::ProcessAsync(ev.fromPath, ev.pathid, ev.msg);
    }
  }

  void
  EndpointRX::PumpInbound(
      std::string_view endpointName,
      const HandleInboundFn& handleInbound,
      const ConvoRXFn& onConvoRX)
  {
    // Handle inbound traffic sorted by seqno within each conversation and interleaved
    // round-robin across conversations so lower-seqno clients cannot starve higher-seqno ones.
    for (const auto& msg_ptr : util::OrderRoundRobinByFlow(
             inboundTrafficQueue.drain(),
             inboundDrainCursor,
             [](const ProtocolMessagePtr& m) { return m->tag; },
             [](const ProtocolMessagePtr& a, const ProtocolMessagePtr& b) {
               return a->seqno < b->seqno;
             }))
    {
      auto& msg = *msg_ptr;
      log::debug(
          logcat,
          "{} handle inbound packet on {} {} bytes seqno={}",
          endpointName,
          msg.tag,
          msg.payload.size(),
          msg.seqno);
      if (handleInbound(msg.tag, std::move(msg.payload), msg.proto, msg.seqno))
      {
        onConvoRX(msg.tag);
      }
      else
      {
        log::warning(logcat, "Failed to handle inbound message");
      }
    }
  }

}  // namespace llarp::service
