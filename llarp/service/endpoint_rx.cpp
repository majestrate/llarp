#include <llarp/service/endpoint_rx.hpp>

#include <llarp/runtime/task.hpp>
#include <llarp/service/protocol.hpp>

#include <utility>

namespace llarp::service
{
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

}  // namespace llarp::service
