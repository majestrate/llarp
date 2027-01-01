#include <llarp/service/endpoint_crypto.hpp>

#include <chrono>
#include <optional>
#include <utility>

namespace llarp::service
{
  namespace
  {
    template <typename Fn>
    bool
    TryDispatchWithKeepalive(
        runtime::Actor& actor, const std::weak_ptr<void>& weakKeepalive, Fn&& fn)
    {
      if (not actor.running())
        return false;
      try
      {
        actor.dispatch(
            [weak = weakKeepalive, func = std::forward<Fn>(fn)]() -> runtime::Task<void> {
              auto keepalive = weak.lock();
              if (not keepalive)
                co_return;
              func([keepalive]() { return keepalive; });
            });
        return true;
      }
      catch (const runtime::ActorNotRunning&)
      {
        return false;
      }
    }
  }  // namespace

  void
  CryptoPipeline::PruneKeys(const std::function<bool(const ConvoTag&)>& keep)
  {
    recv.PruneKeys(keep);
    ackSend.PruneKeys(keep);
    send.PruneKeys(keep);
    std::erase_if(inFlightAckBatches, [&keep](const auto& kv) { return not keep(kv.first); });
    std::erase_if(inFlightSendBatches, [&keep](const auto& kv) { return not keep(kv.first); });
  }

  void
  CryptoPipeline::EraseKey(const ConvoTag& tag)
  {
    recv.EraseKey(tag);
    ackSend.EraseKey(tag);
    send.EraseKey(tag);
    inFlightAckBatches.erase(tag);
    inFlightSendBatches.erase(tag);
  }

  bool
  CryptoPipeline::HasStalledRecvGap() const noexcept
  {
    return recv.HasStalledGap();
  }

  bool
  CryptoPipeline::HasStalledSendGap() const noexcept
  {
    return ackSend.HasStalledGap() or send.HasStalledGap();
  }

  bool
  CryptoPipeline::CanSendAck(const ConvoTag& tag)
  {
    return inFlightAckBatches[tag] < MaxInFlightAckBatchesPerConvo;
  }

  bool
  CryptoPipeline::CanSendData(const ConvoTag& tag)
  {
    return inFlightSendBatches[tag] < MaxInFlightSendBatchesPerConvo;
  }

  size_t&
  CryptoPipeline::InFlightCount(const ConvoTag& tag, bool isAck)
  {
    return isAck ? inFlightAckBatches[tag] : inFlightSendBatches[tag];
  }

  void
  CryptoPipeline::DecrementInFlight(const ConvoTag& tag, bool isAck)
  {
    auto& map = isAck ? inFlightAckBatches : inFlightSendBatches;
    if (auto itr = map.find(tag); itr != map.end())
    {
      if (itr->second <= 1)
        map.erase(itr);
      else
        --itr->second;
    }
  }

  thread::KeyedTicket
  CryptoPipeline::AllocateRecvTicket(const ConvoTag& tag)
  {
    return recv.AllocateTicket(tag);
  }

  thread::KeyedTicket
  CryptoPipeline::AllocateSendTicket(const ConvoTag& tag, bool isAck)
  {
    return isAck ? ackSend.AllocateTicket(tag) : send.AllocateTicket(tag);
  }

  void
  CryptoPipeline::EnqueueRecv(
      const ConvoTag& tag,
      thread::KeyedTicket ticket,
      OrderedRecvBatch batch,
      const VoidCallback& scheduleFlush)
  {
    recv.Complete(tag, std::move(ticket), std::move(batch), scheduleFlush);
  }

  void
  CryptoPipeline::DropRecv(
      const ConvoTag& tag, thread::KeyedTicket ticket, const VoidCallback& scheduleFlush)
  {
    recv.Drop(tag, ticket, scheduleFlush);
  }

  void
  CryptoPipeline::CompleteSend(
      const ConvoTag& tag,
      thread::KeyedTicket ticket,
      EncodedSendBatch batch,
      bool isAck,
      const VoidCallback& scheduleFlush)
  {
    auto& queue = isAck ? ackSend : send;
    queue.Complete(tag, std::move(ticket), std::move(batch), scheduleFlush);
  }

  void
  CryptoPipeline::TriggerRecvFlush(
      runtime::Actor& actor,
      const std::weak_ptr<void>& weakKeepalive,
      const LoopFn& getLoop,
      const RecvCallback& deliver)
  {
    const bool dispatched = TryDispatchWithKeepalive(
        actor, weakKeepalive, [this, &actor, getLoop, deliver](const KeepAliveFn& getKeepalive) {
          FlushRecv(actor, getKeepalive, getLoop, deliver);
        });
    if (not dispatched)
      recv.CancelScheduledFlush();
  }

  void
  CryptoPipeline::FlushRecv(
      runtime::Actor& actor,
      const KeepAliveFn& getKeepalive,
      const LoopFn& getLoop,
      const RecvCallback& deliver)
  {
    const auto deadline = recv.Drain(deliver);
    if (deadline and not recvRetryArmed and actor.running())
    {
      if (auto loop = getLoop())
      {
        const auto now = decltype(recv)::Clock::now();
        const auto delay =
            *deadline > now ? std::chrono::duration_cast<llarp_time_t>(*deadline - now) + 1ms : 1ms;
        recvRetryArmed = true;
        try
        {
          actor.dispatch([this,
                          delay,
                          &actor,
                          loop = std::move(loop),
                          keepalive = getKeepalive(),
                          getLoop,
                          deliver]() mutable {
            return RetryRecvAfter(
                delay,
                actor,
                std::move(loop),
                std::move(keepalive),
                std::move(getLoop),
                std::move(deliver));
          });
        }
        catch (const runtime::ActorNotRunning&)
        {
          recvRetryArmed = false;
        }
      }
    }
  }

  runtime::Task<void>
  CryptoPipeline::RetryRecvAfter(
      llarp_time_t delay,
      runtime::Actor& actor,
      EventLoop_ptr loop,
      std::shared_ptr<void> keepalive,
      LoopFn getLoop,
      RecvCallback deliver)
  {
    co_await loop->sleep(delay, actor);
    if (not actor.running())
      co_return;
    try
    {
      co_await actor.invoke([this, &actor, &keepalive, &getLoop, &deliver]() {
        recvRetryArmed = false;
        FlushRecv(actor, [&keepalive]() { return keepalive; }, getLoop, deliver);
      });
    }
    catch (const runtime::ActorNotRunning&)
    {
      co_return;
    }
  }

  void
  CryptoPipeline::TriggerSendFlush(
      runtime::Actor& actor,
      const std::weak_ptr<void>& weakKeepalive,
      const LoopFn& getLoop,
      const SendCallback& deliver,
      const VoidCallback& onFreedInFlight)
  {
    const bool dispatched = TryDispatchWithKeepalive(
        actor,
        weakKeepalive,
        [this, &actor, getLoop, deliver, onFreedInFlight](const KeepAliveFn& getKeepalive) {
          FlushSend(actor, getKeepalive, getLoop, deliver, onFreedInFlight);
        });
    if (not dispatched)
    {
      ackSend.CancelScheduledFlush();
      send.CancelScheduledFlush();
    }
  }

  void
  CryptoPipeline::FlushSend(
      runtime::Actor& actor,
      const KeepAliveFn& getKeepalive,
      const LoopFn& getLoop,
      const SendCallback& deliver,
      const VoidCallback& onFreedInFlight)
  {
    bool freedInFlight = false;
    auto handleBatch = [this, &deliver, &freedInFlight](bool isAck, EncodedSendBatch&& batch) {
      auto& inFlightMap = isAck ? inFlightAckBatches : inFlightSendBatches;
      if (auto itr = inFlightMap.find(batch.tag); itr != inFlightMap.end())
      {
        if (itr->second <= 1)
          inFlightMap.erase(itr);
        else
          --itr->second;
        freedInFlight = true;
      }
      deliver(std::move(batch));
    };

    // Drain pure TCP ACK batches ahead of bulk data batches so ACKs never wait behind bulk
    // encryption completions.
    const auto ackDeadline = ackSend.Drain(
        [&handleBatch](EncodedSendBatch&& batch) { handleBatch(true, std::move(batch)); });
    const auto dataDeadline = send.Drain(
        [&handleBatch](EncodedSendBatch&& batch) { handleBatch(false, std::move(batch)); });

    std::optional<decltype(send)::TimePoint> deadline = ackDeadline;
    if (dataDeadline and (not deadline or *dataDeadline < *deadline))
      deadline = dataDeadline;

    if (freedInFlight and onFreedInFlight)
      onFreedInFlight();
    if (deadline and not sendRetryArmed and actor.running())
    {
      if (auto loop = getLoop())
      {
        const auto now = decltype(send)::Clock::now();
        const auto delay =
            *deadline > now ? std::chrono::duration_cast<llarp_time_t>(*deadline - now) + 1ms : 1ms;
        sendRetryArmed = true;
        try
        {
          actor.dispatch([this,
                          delay,
                          &actor,
                          loop = std::move(loop),
                          keepalive = getKeepalive(),
                          getLoop,
                          deliver,
                          onFreedInFlight]() mutable {
            return RetrySendAfter(
                delay,
                actor,
                std::move(loop),
                std::move(keepalive),
                std::move(getLoop),
                std::move(deliver),
                std::move(onFreedInFlight));
          });
        }
        catch (const runtime::ActorNotRunning&)
        {
          sendRetryArmed = false;
        }
      }
    }
  }

  runtime::Task<void>
  CryptoPipeline::RetrySendAfter(
      llarp_time_t delay,
      runtime::Actor& actor,
      EventLoop_ptr loop,
      std::shared_ptr<void> keepalive,
      LoopFn getLoop,
      SendCallback deliver,
      VoidCallback onFreedInFlight)
  {
    co_await loop->sleep(delay, actor);
    if (not actor.running())
      co_return;
    try
    {
      co_await actor.invoke([this, &actor, &keepalive, &getLoop, &deliver, &onFreedInFlight]() {
        sendRetryArmed = false;
        FlushSend(actor, [&keepalive]() { return keepalive; }, getLoop, deliver, onFreedInFlight);
      });
    }
    catch (const runtime::ActorNotRunning&)
    {
      co_return;
    }
  }

}  // namespace llarp::service
