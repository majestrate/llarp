#include <llarp/util/alloc.h>
#include <llarp/service/sendcontext.hpp>

#include <llarp/router/abstractrouter.hpp>
#include <llarp/messages/relay.hpp>
#include <llarp/net/ip_packet.hpp>
#include <llarp/util/logging.hpp>
#include <llarp/routing/path_transfer_message.hpp>
#include <llarp/service/endpoint.hpp>
#include <cmath>
#include <functional>
#include <utility>
#include <unordered_set>
#include <llarp/crypto/crypto.hpp>

namespace llarp::service
{
  static auto logcat = log::Cat("service");

  static constexpr size_t SendContextQueueSize = 2048;

  SendContext::SendContext(
      ServiceInfo ident, const Introduction& intro, path::PathSet* send, Endpoint* ep)
      : m_PathSet(send)
      , m_DataHandler(ep)
      , m_Endpoint(ep)
      , createdAt(ep->Now())
      , m_SendQueue(SendContextQueueSize)
      , remoteIdent(std::move(ident))
      , remoteIntro(intro)
  {}

  bool
  SendContext::Send(std::shared_ptr<ProtocolFrame> msg, path::Path_ptr path)
  {
    if (path->IsReady()
        and m_SendQueue.tryPushBack(
                std::make_pair(
                    std::make_shared<routing::PathTransferMessage>(*msg, remoteIntro.pathID),
                    std::move(path)))
            == thread::QueueReturn::Success)
    {
      m_Endpoint->TriggerPump();
      return true;
    }
    return false;
  }

  runtime::Task<void>
  SendContext::FlushBatch(
      std::shared_ptr<void> selfRef,
      std::shared_ptr<path::PathSet> epRef,
      std::vector<SendEvent_t> items)
  {
    auto* r = m_Endpoint->Router();
    auto rttRMS = 0ms;
    size_t num{};
    auto& epActor = m_Endpoint->actor();
    runtime::Actor* current_actor = &epActor;
    std::vector<size_t> sent_indices;
    sent_indices.reserve(items.size());
    for (size_t i = 0; i < items.size(); ++i)
    {
      auto& [msg, path] = items[i];
      auto& path_actor = path->owningActor();
      if (&path_actor != current_actor)
      {
        if (not co_await path_actor.schedule())
          co_return;
        current_actor = &path_actor;
      }
      msg->S = path->NextSeqNo();
      if (co_await path->SendRoutingMessage(*msg, r))
        sent_indices.push_back(i);
    }
    if (current_actor != &epActor)
    {
      if (not co_await epActor.schedule())
        co_return;
    }
    for (size_t i : sent_indices)
    {
      auto& [msg, path] = items[i];
      m_Endpoint->m_Overhead.RecordOverhead(*msg);
      lastGoodSend = r->Now();
      m_Endpoint->ConvoTagTX(msg->T.T);
      const auto rtt = (path->intro.latency + remoteIntro.latency) * 2;
      rttRMS += rtt * rtt.count();
      ++num;
    }
    if (num > 0)
      estimatedRTT =
          std::chrono::milliseconds{static_cast<int64_t>(std::sqrt(rttRMS.count() / num))};
    (void)selfRef;
    (void)epRef;
  }

  void
  SendContext::FlushUpstream()
  {
    auto batch = m_SendQueue.drain();
    if (batch.empty())
      return;

    auto& epActor = m_Endpoint->actor();
    epActor.dispatch([this,
                      selfRef = SelfRef(),
                      epRef = m_Endpoint->GetSelf(),
                      items = std::move(batch)]() mutable {
      return FlushBatch(std::move(selfRef), std::move(epRef), std::move(items));
    });
  }

  runtime::Task<void>
  SendContext::FlushUpstreamAsync()
  {
    auto batch = m_SendQueue.drain();
    if (batch.empty())
      co_return;
    co_await FlushBatch(SelfRef(), m_Endpoint->GetSelf(), std::move(batch));
  }

  /// send on an established convo tag
  void
  SendContext::EncryptAndSendTo(std::vector<std::vector<byte_t>> datas, ProtocolType t)
  {
    SharedSecret shared{};
    auto path = m_PathSet->GetPathByRouterForKey(
        remoteIntro.router, static_cast<uint64_t>(std::hash<ConvoTag>{}(currentConvoTag)));
    if (not path or not path->IsReady())
    {
      log::warning(
          logcat,
          "{} cannot encrypt and send: no path for intro {}",
          m_PathSet->Name(),
          remoteIntro);
      ShiftIntroRouter(remoteIntro.router);
      return;
    }
    if (!m_DataHandler->GetCachedSessionKeyFor(currentConvoTag, shared))
    {
      log::warning(
          logcat,
          "{} could not send, has no cached session key on session T={}",
          m_PathSet->Name(),
          currentConvoTag);
      markedBad = true;
      return;
    }

    m_DataHandler->PutIntroFor(currentConvoTag, remoteIntro);
    m_DataHandler->PutReplyIntroFor(currentConvoTag, path->intro);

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
      msg.sender = m_Endpoint->GetIdentity().pub;
      msg.proto = t;
      if (idx++ == 0)
        msg.introReply = introReply;
    }

    static constexpr size_t MaxChunkPayloadBytes = constants::service_proto_message_max_size - 256;
    static constexpr size_t MaxAckRawBytes = 192;
    const auto ident = m_Endpoint->GetIdentity();
    auto dispatchQueue = [&](std::deque<ProtocolMessage>& msgs, bool isAck) {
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
          if (auto maybe = m_Endpoint->GetSeqNoForConvo(currentConvoTag); maybe != std::nullopt)
            msg.seqno = *maybe;
          chunk.emplace_back(std::move(msg));
        }
        const uint64_t ticket =
            isAck ? m_OrderedAckSend.AllocateTicket() : m_OrderedSend.AllocateTicket();
        const uint64_t first_seq = sequenceNo.fetch_add(1, std::memory_order_relaxed) + 1;
        m_Endpoint->Loop()->spawn(EncryptAndSendAsync(
            SelfRef(),
            m_Endpoint->GetSelf(),
            ticket,
            first_seq,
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
  SendContext::TriggerOrderedSendFlush(std::shared_ptr<void> selfRef)
  {
    auto& epActor = m_Endpoint->actor();
    if (not epActor.running())
    {
      m_OrderedAckSend.CancelScheduledFlush();
      m_OrderedSend.CancelScheduledFlush();
      return;
    }
    epActor.dispatch(
        [this, self_ref = std::move(selfRef), ep = m_Endpoint->GetSelf()]() -> runtime::Task<void> {
          (void)self_ref;
          (void)ep;
          FlushOrderedSend();
          co_return;
        });
  }

  void
  SendContext::DrainOrderedSendBatch(
      AbstractRouter* r,
      runtime::Actor& epActor,
      llarp_time_t& rttRMS,
      size_t& num,
      std::vector<EncodedSendEvent>&& batch)
  {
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
      const auto rtt = (ev.path->intro.latency + remoteIntro.latency) * 2;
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
        m_Endpoint->m_Overhead.RecordOverhead(overhead, total_size);
        lastGoodSend = r->Now();
        m_Endpoint->ConvoTagTX(tag);
        rttRMS += rtt * rtt.count();
        ++num;
      }
    }
  }

  void
  SendContext::FlushOrderedSend()
  {
    auto* r = m_Endpoint->Router();
    auto& epActor = m_Endpoint->actor();
    auto rttRMS = 0ms;
    size_t num{};
    auto drainFn = std::bind_front(
        &SendContext::DrainOrderedSendBatch,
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
      if (auto loop = m_Endpoint->Loop())
      {
        const auto now = decltype(m_OrderedSend)::Clock::now();
        const auto delay =
            *deadline > now ? std::chrono::duration_cast<llarp_time_t>(*deadline - now) + 1ms : 1ms;
        m_OrderedSendRetryArmed = true;
        loop->spawn(RetryOrderedSendAfter(SelfRef(), m_Endpoint->GetSelf(), delay));
      }
    }
  }

  void
  SendContext::TickOrderedSend()
  {
    if (m_OrderedAckSend.HasStalledGap() or m_OrderedSend.HasStalledGap())
      FlushOrderedSend();
  }

  runtime::Task<void>
  SendContext::RetryOrderedSendAfter(
      std::shared_ptr<void> selfRef, std::shared_ptr<path::PathSet> epRef, llarp_time_t delay)
  {
    (void)selfRef;
    (void)epRef;
    auto& epActor = m_Endpoint->actor();
    if (auto loop = m_Endpoint->Loop())
      co_await loop->sleep(delay, epActor);
    if (not epActor.running() or not co_await epActor.schedule())
      co_return;
    m_OrderedSendRetryArmed = false;
    FlushOrderedSend();
  }

  runtime::Task<void>
  SendContext::EncryptAndSendAsync(
      std::shared_ptr<void> selfRef,
      std::shared_ptr<path::PathSet> epRef,
      uint64_t ticket,
      uint64_t firstSeqNo,
      Introduction introReply,
      std::deque<ProtocolMessage> msgs,
      SharedSecret shared,
      path::Path_ptr path,
      Identity ident,
      uint16_t priority,
      bool isAck)
  {
    const auto dest_path = remoteIntro.pathID;
    const auto tag = currentConvoTag;
    co_await m_Endpoint->Router()->ScheduleWork();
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
      ptm.P = dest_path;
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
        log::error(logcat, "{} failed to sign message", m_PathSet->Name());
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

  bool
  SendContext::AuthWaiter::await_suspend(std::coroutine_handle<> h)
  {
    handle = h;
    if (owner.m_AuthState == AuthState::None)
    {
      if (owner.IntroGenerated())
      {
        result = AuthResult{
            .code = AuthResultCode::eAuthFailed, .reason = "intro already generated without auth"};
        resolved = true;
        return false;
      }
      // Initiate auth before registering this waiter so a synchronous completion updates
      // m_AuthState/m_AuthResult without re-entrantly resuming this coroutine frame.
      owner.AsyncGenIntro(authdata, ProtocolType::Auth);
      if (owner.m_AuthState == AuthState::Accepted or owner.m_AuthState == AuthState::Rejected)
      {
        if (owner.m_AuthResult)
          result = *owner.m_AuthResult;
        resolved = true;
        return false;
      }
      if (owner.m_AuthState == AuthState::None)
      {
        result = AuthResult{.code = AuthResultCode::eAuthFailed, .reason = "failed to send auth"};
        resolved = true;
        return false;
      }
    }
    owner.m_AuthWaiters.push_back(this);
    return true;
  }

  runtime::Task<AuthResult>
  SendContext::AsyncSendAuth()
  {
    if (m_AuthState == AuthState::Accepted or m_AuthState == AuthState::Rejected)
    {
      if (m_AuthResult)
        co_return *m_AuthResult;
      co_return AuthResult{
          .code = m_AuthState == AuthState::Accepted ? AuthResultCode::eAuthAccepted
                                                     : AuthResultCode::eAuthRejected,
          .reason = "auth completed"};
    }
    if (m_AuthState == AuthState::Pending)
      co_return co_await AuthWaiter{.owner = *this, .authdata = {}};
    if (const auto maybe = m_Endpoint->MaybeGetAuthInfoForEndpoint(remoteIdent.Addr()))
    {
      const std::span<const byte_t> authdata{
          reinterpret_cast<const byte_t*>(maybe->token.data()), maybe->token.size()};
      co_return co_await AuthWaiter{.owner = *this, .authdata = authdata};
    }
    co_return AuthResult{AuthResultCode::eAuthAccepted, "no auth needed"};
  }

  void
  SendContext::AsyncEncryptAndSendTo(std::vector<std::vector<byte_t>> msgs, ProtocolType protocol)
  {
    if (IntroSent())
    {
      EncryptAndSendTo(std::move(msgs), protocol);
      return;
    }
    // have we generated the initial intro but not sent it yet? bail here so we don't cause
    // bullshittery
    if (IntroGenerated() and not IntroSent())
    {
      log::warning(
          logcat,
          "{} we have generated an intial handshake but have not sent it yet so we drop a packet "
          "to prevent bullshittery",
          m_PathSet->Name());
      return;
    }
    const auto maybe = m_Endpoint->MaybeGetAuthInfoForEndpoint(remoteIdent.Addr());
    if (maybe.has_value())
    {
      // send auth message
      const std::span<const byte_t> authdata{
          reinterpret_cast<const byte_t*>(maybe->token.data()), maybe->token.size()};
      AsyncGenIntro(authdata, ProtocolType::Auth);
    }
    else
    {
      if (msgs.empty())
        return;
      std::span<byte_t> buf{msgs[0]};
      AsyncGenIntro(buf, protocol);
    }
  }

  SendContext::~SendContext()
  {
    if (not m_AuthWaiters.empty())
      ResolveAuth(AuthResult{.code = AuthResultCode::eAuthFailed, .reason = "context destroyed"});
  }

  std::shared_ptr<void>
  SendContext::SelfRef()
  {
    return {};
  }

  bool
  SendContext::AuthWaiter::await_ready() const noexcept
  {
    return owner.m_AuthState == AuthState::Accepted or owner.m_AuthState == AuthState::Rejected;
  }

  AuthResult
  SendContext::AuthWaiter::await_resume() noexcept
  {
    if (resolved)
      return std::move(result);
    if (owner.m_AuthResult)
      return *owner.m_AuthResult;
    return std::move(result);
  }

  void
  SendContext::ResolveAuth(AuthResult result)
  {
    if (m_AuthState != AuthState::Accepted and m_AuthState != AuthState::Rejected)
    {
      m_AuthState = (result.code == AuthResultCode::eAuthAccepted) ? AuthState::Accepted
                                                                   : AuthState::Rejected;
      m_AuthResult = std::move(result);
    }
    auto waiters = std::move(m_AuthWaiters);
    m_AuthWaiters.clear();
    const AuthResult cached = m_AuthResult.value_or(
        AuthResult{
            .code = m_AuthState == AuthState::Accepted ? AuthResultCode::eAuthAccepted
                                                       : AuthResultCode::eAuthRejected,
            .reason = "auth completed"});
    for (auto* w : waiters)
    {
      if (w and not w->resolved)
      {
        w->result = cached;
        w->resolved = true;
        if (w->handle)
          w->handle.resume();
      }
    }
  }

  void
  SendContext::FailPendingAuth(AuthResult result)
  {
    if (m_AuthState == AuthState::Accepted or m_AuthState == AuthState::Rejected)
      return;
    m_AuthState = AuthState::None;
    m_AuthResult.reset();
    auto waiters = std::move(m_AuthWaiters);
    m_AuthWaiters.clear();
    for (auto* w : waiters)
    {
      if (w and not w->resolved)
      {
        w->result = result;
        w->resolved = true;
        if (w->handle)
          w->handle.resume();
      }
    }
  }

  bool
  SendContext::ShiftIntroduction(bool rebuild)
  {
    (void)rebuild;
    return true;
  }

}  // namespace llarp::service
