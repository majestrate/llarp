#include <llarp/util/alloc.h>
#include <llarp/service/outbound_tx.hpp>

#include <llarp/crypto/crypto.hpp>
#include <llarp/messages/relay.hpp>
#include <llarp/net/ip_packet.hpp>
#include <llarp/path/pathset.hpp>
#include <llarp/router/abstractrouter.hpp>
#include <llarp/routing/path_transfer_message.hpp>
#include <llarp/service/auth.hpp>
#include <llarp/service/endpoint.hpp>
#include <llarp/service/identity.hpp>
#include <llarp/service/protocol.hpp>
#include <llarp/util/logging.hpp>

#include <cmath>
#include <functional>
#include <utility>

namespace llarp::service
{
  static auto logcat = log::Cat("service");

  static constexpr size_t OutboundTXQueueSize = 2048;

  OutboundTX::OutboundTX(path::PathSet& send, Endpoint& ep, Hooks hooks)
      : m_PathSet(send)
      , m_DataHandler(ep)
      , m_Endpoint(ep)
      , m_SendQueue(OutboundTXQueueSize)
      , m_Hooks(std::move(hooks))
  {}

  bool
  OutboundTX::Send(
      std::shared_ptr<ProtocolFrame> msg, path::Path_ptr path, const PathID_t& destPath)
  {
    if (path->IsReady()
        and m_SendQueue.tryPushBack(
                std::make_pair(
                    std::make_shared<routing::PathTransferMessage>(*msg, destPath),
                    std::move(path)))
            == thread::QueueReturn::Success)
    {
      m_Endpoint.TriggerPump();
      return true;
    }
    return false;
  }

  runtime::Task<void>
  OutboundTX::FlushBatch(
      std::shared_ptr<void> selfRef,
      std::shared_ptr<path::PathSet> epRef,
      std::vector<SendEvent_t> items)
  {
    auto* r = m_Endpoint.Router();
    auto rttRMS = 0ms;
    size_t num{};
    auto& epActor = m_Endpoint.actor();
    std::vector<size_t> sent_indices;
    sent_indices.reserve(items.size());
    for (size_t i = 0; i < items.size(); ++i)
    {
      auto& [msg, path] = items[i];
      auto& path_actor = path->owningActor();
      bool ran = false;
      const bool sent = co_await path_actor.invoke([&ran, &msg, &path, r]() -> runtime::Task<bool> {
        ran = true;
        msg->S = path->NextSeqNo();
        co_return co_await path->SendRoutingMessage(*msg, r);
      });
      if (not ran)
        co_return;
      if (sent)
        sent_indices.push_back(i);
    }
    co_await epActor.invoke([this, &sent_indices, &items, r, &rttRMS, &num]() {
      const auto remoteLatency = m_Hooks.remoteIntroLatency();
      for (size_t i : sent_indices)
      {
        auto& [msg, path] = items[i];
        m_Endpoint.RecordOverhead(*msg);
        lastGoodSend = r->Now();
        m_Endpoint.ConvoTagTX(msg->T.T);
        const auto rtt = (path->intro.latency + remoteLatency) * 2;
        rttRMS += rtt * rtt.count();
        ++num;
      }
      if (num > 0)
        estimatedRTT =
            std::chrono::milliseconds{static_cast<int64_t>(std::sqrt(rttRMS.count() / num))};
    });
    (void)selfRef;
    (void)epRef;
  }

  void
  OutboundTX::FlushUpstream()
  {
    auto batch = m_SendQueue.drain();
    if (batch.empty())
      return;

    auto& epActor = m_Endpoint.actor();
    epActor.dispatch([this,
                      selfRef = m_Hooks.selfRef(),
                      epRef = m_Endpoint.GetSelf(),
                      items = std::move(batch)]() mutable {
      return FlushBatch(std::move(selfRef), std::move(epRef), std::move(items));
    });
  }

  runtime::Task<void>
  OutboundTX::FlushUpstreamAsync()
  {
    auto batch = m_SendQueue.drain();
    if (batch.empty())
      co_return;
    co_await FlushBatch(m_Hooks.selfRef(), m_Endpoint.GetSelf(), std::move(batch));
  }

  void
  OutboundTX::EncryptAndSendTo(
      std::vector<std::vector<byte_t>> datas,
      ProtocolType t,
      const Introduction& remoteIntro,
      const ConvoTag& convoTag,
      bool& markedBad)
  {
    SharedSecret shared{};
    auto path = m_PathSet.GetPathByRouterForKey(
        remoteIntro.router, static_cast<uint64_t>(std::hash<ConvoTag>{}(convoTag)));
    if (not path or not path->IsReady())
    {
      log::warning(
          logcat,
          "{} cannot encrypt and send: no path for intro {}",
          m_PathSet.Name(),
          remoteIntro);
      m_Hooks.shiftIntroRouter(remoteIntro.router);
      return;
    }
    if (!m_DataHandler.GetCachedSessionKeyFor(convoTag, shared))
    {
      log::warning(
          logcat,
          "{} could not send, has no cached session key on session T={}",
          m_PathSet.Name(),
          convoTag);
      markedBad = true;
      return;
    }

    m_DataHandler.PutIntroFor(convoTag, remoteIntro);
    m_DataHandler.PutReplyIntroFor(convoTag, path->intro);

    Introduction introReply = path->intro;
    std::deque<ProtocolMessage> ackMsgs;
    std::deque<ProtocolMessage> dataMsgs;
    size_t ackIdx{};
    size_t dataIdx{};
    for (auto& data : datas)
    {
      const bool isAck = net::IsSmallTCPControlPacket(data);
      auto& target = isAck ? ackMsgs : dataMsgs;
      auto& idx = isAck ? ackIdx : dataIdx;
      auto& msg = target.emplace_back();
      msg.PutBuffer(std::move(data));
      msg.sender = m_Endpoint.GetIdentity().pub;
      msg.proto = t;
      if (idx++ == 0)
        msg.introReply = introReply;
    }

    static constexpr size_t MaxChunkPayloadBytes = constants::service_proto_message_max_size - 256;
    static constexpr size_t MaxAckRawBytes = 192;
    const auto ident = m_Endpoint.GetIdentity();
    const auto destPath = remoteIntro.pathID;
    auto dispatchQueue = [this, &convoTag, &destPath, &introReply, &shared, &path, &ident](
                             std::deque<ProtocolMessage>& msgs, bool isAck) {
      while (not msgs.empty())
      {
        std::deque<ProtocolMessage> chunk;
        size_t approx_bytes = 0;
        while (not msgs.empty())
        {
          const size_t raw_size = msgs.front().payload.size();
          const size_t msg_bytes = isAck ? raw_size : (raw_size + 256);
          const size_t max_bytes = isAck ? MaxAckRawBytes : MaxChunkPayloadBytes;
          if (not chunk.empty() and approx_bytes + msg_bytes > max_bytes)
            break;
          approx_bytes += msg_bytes;
          auto msg = std::move(msgs.front());
          msgs.pop_front();
          if (auto maybe = m_Endpoint.GetSeqNoForConvo(convoTag); maybe != std::nullopt)
            msg.seqno = *maybe;
          chunk.emplace_back(std::move(msg));
        }
        const uint64_t ticket =
            isAck ? m_OrderedAckSend.AllocateTicket() : m_OrderedSend.AllocateTicket();
        const uint64_t first_seq = sequenceNo.fetch_add(1, std::memory_order_relaxed) + 1;
        m_Endpoint.Loop()->spawn(EncryptAndSendAsync(
            m_Hooks.selfRef(),
            m_Endpoint.GetSelf(),
            ticket,
            first_seq,
            destPath,
            convoTag,
            introReply,
            std::move(chunk),
            shared,
            path,
            ident,
            isAck ? RELAY_ACK_PRIORITY : uint16_t{0},
            isAck));
      }
    };
    dispatchQueue(ackMsgs, true);
    dispatchQueue(dataMsgs, false);
  }

  void
  OutboundTX::TriggerOrderedSendFlush(std::shared_ptr<void> selfRef)
  {
    auto& epActor = m_Endpoint.actor();
    if (not epActor.running())
    {
      m_OrderedAckSend.CancelScheduledFlush();
      m_OrderedSend.CancelScheduledFlush();
      return;
    }
    try
    {
      epActor.dispatch(
          [this,
           self_ref = std::move(selfRef),
           ep = m_Endpoint.GetSelf()]() -> runtime::Task<void> {
            (void)self_ref;
            (void)ep;
            FlushOrderedSend();
            co_return;
          });
    }
    catch (const runtime::ActorNotRunning&)
    {
      m_OrderedAckSend.CancelScheduledFlush();
      m_OrderedSend.CancelScheduledFlush();
    }
  }

  void
  OutboundTX::DrainOrderedSendBatch(
      AbstractRouter* r,
      runtime::Actor& epActor,
      llarp_time_t& rttRMS,
      size_t& num,
      std::vector<EncodedSendEvent>&& batch)
  {
    const auto remoteLatency = m_Hooks.remoteIntroLatency();
    for (auto& ev : batch)
    {
      if (not ev.path or not ev.path->IsReady())
        continue;
      const auto overhead = ev.overhead;
      const auto total_size = ev.total_size;
      const auto tag = ev.tag;
      const auto priority = ev.priority;
      const uint64_t rawHash = static_cast<uint64_t>(std::hash<ConvoTag>{}(tag));
      const uint64_t flowKey = rawHash ? rawHash : uint64_t{1};
      const auto rtt = (ev.path->intro.latency + remoteLatency) * 2;
      auto& pathActor = ev.path->owningActor();
      bool submitted = false;
      if (&pathActor == &epActor)
      {
        submitted =
            ev.path->SubmitEncodedUpstream(std::move(ev.payload), ev.nonce, r, priority, flowKey);
      }
      else
      {
        auto path = std::move(ev.path);
        pathActor.dispatch([p = path,
                            payload = std::move(ev.payload),
                            nonce = ev.nonce,
                            r,
                            priority,
                            flowKey]() mutable {
          p->SubmitEncodedUpstream(std::move(payload), nonce, r, priority, flowKey);
        });
        submitted = true;
      }
      if (submitted)
      {
        m_Endpoint.RecordOverhead(overhead, total_size);
        lastGoodSend = r->Now();
        m_Endpoint.ConvoTagTX(tag);
        rttRMS += rtt * rtt.count();
        ++num;
      }
    }
  }

  void
  OutboundTX::FlushOrderedSend()
  {
    auto* r = m_Endpoint.Router();
    auto& epActor = m_Endpoint.actor();
    auto rttRMS = 0ms;
    size_t num{};
    auto drainFn = std::bind_front(
        &OutboundTX::DrainOrderedSendBatch,
        this,
        r,
        std::ref(epActor),
        std::ref(rttRMS),
        std::ref(num));
    const auto ackDeadline = m_OrderedAckSend.Drain(drainFn);
    const auto dataDeadline = m_OrderedSend.Drain(drainFn);
    std::optional<decltype(m_OrderedSend)::TimePoint> deadline = ackDeadline;
    if (dataDeadline and (not deadline or *dataDeadline < *deadline))
      deadline = dataDeadline;
    if (num > 0)
      estimatedRTT =
          std::chrono::milliseconds{static_cast<int64_t>(std::sqrt(rttRMS.count() / num))};
    if (deadline and not m_OrderedSendRetryArmed and epActor.running())
    {
      if (auto loop = m_Endpoint.Loop())
      {
        const auto now = decltype(m_OrderedSend)::Clock::now();
        const auto delay =
            *deadline > now ? std::chrono::duration_cast<llarp_time_t>(*deadline - now) + 1ms : 1ms;
        m_OrderedSendRetryArmed = true;
        loop->spawn(RetryOrderedSendAfter(m_Hooks.selfRef(), m_Endpoint.GetSelf(), delay));
      }
    }
  }

  void
  OutboundTX::TickOrderedSend()
  {
    if (m_OrderedAckSend.HasStalledGap() or m_OrderedSend.HasStalledGap())
      FlushOrderedSend();
  }

  runtime::Task<void>
  OutboundTX::RetryOrderedSendAfter(
      std::shared_ptr<void> selfRef, std::shared_ptr<path::PathSet> epRef, llarp_time_t delay)
  {
    (void)selfRef;
    (void)epRef;
    auto& epActor = m_Endpoint.actor();
    if (auto loop = m_Endpoint.Loop())
      co_await loop->sleep(delay, epActor);
    if (not epActor.running())
      co_return;
    co_await epActor.invoke([this]() {
      m_OrderedSendRetryArmed = false;
      FlushOrderedSend();
    });
  }

  runtime::Task<void>
  OutboundTX::EncryptAndSendAsync(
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
      bool isAck)
  {
    const auto pathSetName = m_PathSet.Name();
    co_await m_Endpoint.Router()->ScheduleWork();
    std::vector<EncodedSendEvent> events;
    bool used_first_seq = false;
    size_t prev_sz = msgs.size();
    size_t iters = 0;
    while (not msgs.empty())
    {
      if (iters and msgs.size() == prev_sz)
        break;
      prev_sz = msgs.size();
      ++iters;
      routing::PathTransferMessage ptm{};
      ptm.P = destPath;
      Randomize(ptm.Y);
      ProtocolFrame& f = ptm.T;
      f.R = 0;
      Randomize(f.N);
      f.T = tag;
      f.S = used_first_seq ? (sequenceNo.fetch_add(1, std::memory_order_relaxed) + 1) : firstSeqNo;
      used_first_seq = true;
      f.F = introReply.pathID;
      if (not f.EncryptAndSign(msgs, shared, ident))
      {
        log::error(logcat, "{} failed to sign message", pathSetName);
        break;
      }
      ptm.S = path->NextSeqNo();
      EncodedSendEvent ev;
      ev.overhead = overhead_for(ptm);
      ev.total_size = total_size_for(ptm);
      if (not path::Path::EncodeRoutingMessage(ptm, ev.payload, ev.nonce))
        continue;
      if (path->SupportsRelayECN())
        SetTunnelNonceFlags(ev.nonce, ClearTunnelECNCE());
      ev.path = path;
      ev.tag = tag;
      ev.priority = priority;
      events.emplace_back(std::move(ev));
    }
    auto& queue = isAck ? m_OrderedAckSend : m_OrderedSend;
    queue.Complete(ticket, std::move(events), [this, self_ref = std::move(selfRef)]() mutable {
      TriggerOrderedSendFlush(std::move(self_ref));
    });
    (void)epRef;
  }

  void
  OutboundTX::AsyncEncryptAndSendTo(
      std::vector<std::vector<byte_t>> msgs,
      ProtocolType protocol,
      const Address& remoteAddr,
      const Introduction& remoteIntro,
      const ConvoTag& convoTag,
      bool& markedBad)
  {
    if (m_Hooks.introSent())
    {
      EncryptAndSendTo(std::move(msgs), protocol, remoteIntro, convoTag, markedBad);
      return;
    }
    if (m_Hooks.introGenerated() and not m_Hooks.introSent())
    {
      log::warning(
          logcat,
          "{} we have generated an intial handshake but have not sent it yet so we drop a packet "
          "to prevent bullshittery",
          m_PathSet.Name());
      return;
    }
    const auto maybe = m_Endpoint.MaybeGetAuthInfoForEndpoint(remoteAddr);
    if (maybe.has_value())
    {
      const std::span<const byte_t> authdata{
          reinterpret_cast<const byte_t*>(maybe->token.data()), maybe->token.size()};
      m_Hooks.asyncGenIntro(authdata, ProtocolType::Auth);
    }
    else
    {
      if (msgs.empty())
        return;
      std::span<byte_t> buf{msgs[0]};
      m_Hooks.asyncGenIntro(buf, protocol);
    }
  }

  void
  OutboundTX::EnqueuePacket(std::vector<byte_t>&& buf, ProtocolType t)
  {
    m_WriteQueues[t].emplace_back(std::move(buf));
    if (not m_SendScheduled.exchange(true, std::memory_order_acq_rel))
    {
      auto& epActor = m_Endpoint.actor();
      epActor.dispatch([this, weak = m_Hooks.weakRef(), &epActor]() -> runtime::Task<void> {
        auto self = weak.lock();
        if (not self)
          co_return;
        if (not co_await epActor.defer())
          co_return;
        m_SendScheduled.store(false, std::memory_order_release);
        m_Hooks.sendWriteQueues();
      });
    }
  }

  std::unordered_map<ProtocolType, std::vector<std::vector<byte_t>>>
  OutboundTX::TakeWriteQueues()
  {
    return std::exchange(m_WriteQueues, {});
  }

}  // namespace llarp::service
