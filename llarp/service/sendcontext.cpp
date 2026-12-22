#include <llarp/util/alloc.h>
#include <llarp/service/sendcontext.hpp>

#include <llarp/router/abstractrouter.hpp>
#include <llarp/routing/path_transfer_message.hpp>
#include <llarp/service/endpoint.hpp>
#include <utility>
#include <unordered_set>
#include <llarp/crypto/crypto.hpp>

namespace llarp::service
{
  static auto logcat = log::Cat("service");

  static constexpr size_t SendContextQueueSize = 2048;

  SendContext::SendContext(
      ServiceInfo ident, const Introduction& intro, path::PathSet* send, Endpoint* ep)
      : remoteIdent(std::move(ident))
      , remoteIntro(intro)
      , m_PathSet(send)
      , m_DataHandler(ep)
      , m_Endpoint(ep)
      , createdAt(ep->Now())
      , m_SendQueue(SendContextQueueSize)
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
      m_Endpoint->Router()->TriggerPump();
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
    for (auto& [msg, path] : items)
    {
      auto& path_actor = path->owningActor();
      if (&path_actor != &m_Endpoint->actor())
        co_await path_actor.schedule();
      msg->S = path->NextSeqNo();
      const bool sent = co_await path->SendRoutingMessage(*msg, r);
      if (&path_actor != &m_Endpoint->actor())
        co_await m_Endpoint->actor().schedule();
      if (sent)
      {
        m_Endpoint->m_Overhead.RecordOverhead(*msg);
        lastGoodSend = r->Now();
        m_Endpoint->ConvoTagTX(msg->T.T);
        const auto rtt = (path->intro.latency + remoteIntro.latency) * 2;
        rttRMS += rtt * rtt.count();
        ++num;
      }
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
    std::vector<SendEvent_t> batch;
    while (auto maybe = m_SendQueue.tryPopFront())
      batch.emplace_back(std::move(*maybe));
    if (batch.empty())
      return;

    m_Endpoint->actor().dispatch([this,
                                  selfRef = SelfRef(),
                                  epRef = m_Endpoint->GetSelf(),
                                  items = std::move(batch)]() mutable {
      return FlushBatch(std::move(selfRef), std::move(epRef), std::move(items));
    });
  }

  /// send on an established convo tag
  void
  SendContext::EncryptAndSendTo(std::vector<std::vector<byte_t>> datas, ProtocolType t)
  {
    SharedSecret shared{};
    auto path = m_PathSet->GetPathByRouter(remoteIntro.router);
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

    Introduction introReply{};
    std::deque<ProtocolMessage> msgs;
    size_t idx{};
    for (auto& data : datas)
    {
      auto& msg = msgs.emplace_back();
      std::span<byte_t> buf{data};
      msg.PutBuffer(buf);
      msg.sender = m_Endpoint->GetIdentity().pub;
      msg.proto = t;
      if (auto maybe = m_Endpoint->GetSeqNoForConvo(currentConvoTag); maybe != std::nullopt)
        msg.seqno = *maybe;
      if (idx++)
        continue;
      msg.introReply = path->intro;
      introReply = path->intro;
    }

    m_Endpoint->actor().dispatch([this,
                                  introReply = std::move(introReply),
                                  msgs = std::move(msgs),
                                  shared,
                                  path = std::move(path),
                                  ident = m_Endpoint->GetIdentity()]() mutable {
      return EncryptAndSendAsync(
          std::move(introReply), std::move(msgs), shared, std::move(path), std::move(ident));
    });
  }

  runtime::Task<void>
  SendContext::EncryptAndSendAsync(
      Introduction introReply,
      std::deque<ProtocolMessage> msgs,
      SharedSecret shared,
      path::Path_ptr path,
      Identity ident)
  {
    auto self_ref = SelfRef();
    co_await m_Endpoint->Router()->ScheduleWork();
    while (not msgs.empty())
    {
      auto f = std::make_shared<ProtocolFrame>();
      f->R = 0;
      Randomize(f->N);
      f->T = currentConvoTag;
      f->S = ++sequenceNo;
      f->F = introReply.pathID;
      if (not f->EncryptAndSign(msgs, shared, ident))
      {
        log::error(logcat, "{} failed to sign message", m_PathSet->Name());
        co_return;
      }
      Send(f, path);
    }
  }

  void
  SendContext::AuthWaiter::await_suspend(std::coroutine_handle<> h)
  {
    handle = h;
    owner.m_AuthWaiter = this;
    owner.AsyncGenIntro(authdata, ProtocolType::Auth);
  }

  runtime::Task<AuthResult>
  SendContext::AsyncSendAuth()
  {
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
      EncryptAndSendTo(msgs, protocol);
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

}  // namespace llarp::service
