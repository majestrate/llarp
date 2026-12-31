#include <llarp/util/alloc.h>
#include <llarp/service/outbound_rx.hpp>

#include <llarp/router/abstractrouter.hpp>
#include <llarp/service/endpoint.hpp>
#include <llarp/service/protocol.hpp>
#include <llarp/util/logging.hpp>

#include <optional>
#include <string>
#include <utility>
#include <vector>

namespace llarp::service
{
  static auto logcat = log::Cat("service");

  OutboundRX::OutboundRX(
      Endpoint& endpoint, IDataHandler& dataHandler, AbstractRouter& router, Hooks hooks)
      : m_Endpoint(endpoint)
      , m_DataHandler(dataHandler)
      , m_Router(router)
      , m_Hooks(std::move(hooks))
  {}

  void
  OutboundRX::MarkInboundTrafficVerified(llarp_time_t now)
  {
    lastInboundTraffic = now;
    gotInboundTraffic = true;
  }

  bool
  OutboundRX::ShouldKeepAlive(
      llarp_time_t now, llarp_time_t sendTimeout, llarp_time_t lastKeepAliveAt) const
  {
    const auto sendKeepAliveInterval = sendTimeout / 2;
    if (not gotInboundTraffic)
      return false;
    if (lastInboundTraffic == 0s)
      return false;
    return (now - lastKeepAliveAt) >= sendKeepAliveInterval;
  }

  bool
  OutboundRX::HandleStoppedFrame(path::Path_ptr p, const ProtocolFrame& frame)
  {
    if (not m_Hooks.isStopped())
      return false;
    const auto currentTag = m_Hooks.currentConvoTag();
    if (not frame.R and not currentTag.IsZero() and frame.T == currentTag and not frame.F.IsZero())
    {
      const auto now = m_Endpoint.Now();
      if (lastDeadResetAt == 0s or now >= lastDeadResetAt + 250ms)
      {
        lastDeadResetAt = now;
        m_Endpoint.SendResetConvoTag(frame.T, std::move(p), frame.F);
        m_Router.TriggerPump();
      }
    }
    return true;
  }

  runtime::Task<bool>
  OutboundRX::HandlePathFrame(path::Path_ptr p, ProtocolFrame&& frame)
  {
    auto& epActor = m_Endpoint.actor();
    epActor.dispatch(
        [this, self = m_Hooks.selfRef(), p = std::move(p), f = std::move(frame)]() mutable
            -> runtime::Task<void> {
          (void)self;
          co_await HandleFrame(std::move(p), std::move(f));
        });
    return runtime::make_ready_task(true);
  }

  bool
  OutboundRX::HandlePathFrameFast(path::Path_ptr p, ProtocolFrame&& frame)
  {
    auto& epActor = m_Endpoint.actor();
    if (not epActor.on_actor())
      return false;
    if (HandleStoppedFrame(p, frame))
      return true;
    if (not m_Hooks.awaitingAuth() and m_Endpoint.TryFastHiddenServiceFrame(p, frame))
      return true;
    epActor.dispatch(
        [this, self = m_Hooks.selfRef(), p = std::move(p), f = std::move(frame)]() mutable
            -> runtime::Task<void> {
          (void)self;
          co_await HandleFrame(std::move(p), std::move(f));
        });
    return true;
  }

  runtime::Task<void>
  OutboundRX::HandleFrame(path::Path_ptr p, ProtocolFrame frame)
  {
    auto self = m_Hooks.selfRef();
    auto epRef = m_Endpoint.GetSelf();
    if (not epRef)
      co_return;
    auto& epActor = m_Endpoint.actor();
    co_await epActor.invoke([this, &epActor, &p, &frame]() -> runtime::Task<void> {
      if (HandleStoppedFrame(p, frame))
        co_return;
      const auto currentTag = m_Hooks.currentConvoTag();
      const bool matchesCurrent = not currentTag.IsZero() and frame.T == currentTag;
      if (frame.R)
      {
        ServiceInfo si;
        if (not m_Endpoint.GetSenderFor(frame.T, si))
        {
          log::warning(logcat, "no sender for T={}", frame.T);
          co_return;
        }
        SharedSecret sessionKey{};
        const bool haveSessionKey = m_DataHandler.GetCachedSessionKeyFor(frame.T, sessionKey);
        auto& worker = m_Router.workerActor();
        auto verified = co_await worker.invoke(
            epActor, [&frame, &si, &sessionKey, haveSessionKey]() -> std::optional<std::string> {
              if (not frame.Verify(si))
                return std::nullopt;
              if (not haveSessionKey)
                return std::string{};
              std::vector<ProtocolMessage> msgs{};
              if (frame.DecryptPayloadInto(sessionKey, msgs))
              {
                for (const auto& msg : msgs)
                {
                  if (msg.proto == ProtocolType::Auth and not msg.payload.empty())
                    return std::string{
                        reinterpret_cast<const char*>(msg.payload.data()), msg.payload.size()};
                }
              }
              return std::string{};
            });
        if (verified == std::nullopt)
        {
          log::warning(logcat, "signature verification failed, T={}", frame.T);
          co_return;
        }
        if (matchesCurrent)
          MarkInboundTrafficVerified(m_Endpoint.Now());
        log::warning(logcat, "remove convotag T={} R={}", frame.T, frame.R);

        AuthResult result{.code = AuthResultCode::eAuthFailed, .reason = "unknown reason"};
        if (const auto maybe = AuthResultCodeFromInt(frame.R))
          result.code = *maybe;
        if (not verified->empty())
          result.reason = std::move(*verified);

        m_Endpoint.RemoveConvoTag(frame.T);
        if (matchesCurrent)
          m_Hooks.resolveAuth(std::move(result));
        co_return;
      }
      const auto& ident = m_Endpoint.GetIdentity();
      const bool need_auth_result = matchesCurrent and m_Hooks.awaitingAuth();
      auto msgs = co_await frame.AsyncDecryptAndVerify(
          m_Endpoint.Loop(), p, ident, &m_Endpoint, need_auth_result);
      if (not msgs)
      {
        log::error(logcat, "failed to decrypt and verify frame");
        if (not frame.T.IsZero() and not m_Endpoint.HasConvoTag(frame.T))
        {
          log::warning(logcat, "resetting unknown convotag T={}", frame.T);
          m_Endpoint.SendResetConvoTag(frame.T, std::move(p), frame.F);
        }
        co_return;
      }
      if (not need_auth_result)
        co_return;
      MarkInboundTrafficVerified(m_Endpoint.Now());
      if (m_Hooks.awaitingAuth())
      {
        for (const auto& msg : *msgs)
        {
          if (msg->proto != ProtocolType::Auth)
            continue;
          AuthResult result{.code = AuthResultCode::eAuthAccepted, .reason = "OK"};
          if (not msg->payload.empty())
          {
            result.reason = std::string{
                reinterpret_cast<const char*>(msg->payload.data()), msg->payload.size()};
          }
          m_Hooks.resolveAuth(std::move(result));
          break;
        }
      }
    });
    (void)self;
  }

}  // namespace llarp::service
