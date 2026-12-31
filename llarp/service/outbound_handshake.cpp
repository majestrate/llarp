#include <llarp/util/alloc.h>
#include <llarp/service/outbound_handshake.hpp>

#include <llarp/runtime/broadcast.hpp>
#include <llarp/service/async_key_exchange.hpp>
#include <llarp/service/endpoint.hpp>
#include <llarp/service/intro.hpp>
#include <llarp/service/intro_set.hpp>
#include <llarp/service/protocol.hpp>
#include <llarp/util/logging.hpp>

#include <utility>

namespace llarp::service
{
  static auto logcat = log::Cat("service");

  OutboundHandshake::~OutboundHandshake()
  {
    if (not authResolvers.empty())
      ResolveAuth(AuthResult{.code = AuthResultCode::eAuthFailed, .reason = "context destroyed"});
  }

  bool
  OutboundHandshake::AwaitingAuth() const noexcept
  {
    return authState == AuthState::Pending or not authResolvers.empty();
  }

  bool
  OutboundHandshake::IntroGenerated() const noexcept
  {
    return generatedIntro;
  }

  bool
  OutboundHandshake::IntroSent() const noexcept
  {
    return sentIntro;
  }

  void
  OutboundHandshake::ResolveAuth(AuthResult result)
  {
    if (authState != AuthState::Accepted and authState != AuthState::Rejected)
    {
      authState = (result.code == AuthResultCode::eAuthAccepted) ? AuthState::Accepted
                                                                 : AuthState::Rejected;
      authResult = std::move(result);
    }
    auto resolvers = std::move(authResolvers);
    authResolvers.clear();
    const AuthResult cached = authResult.value_or(
        AuthResult{
            .code = authState == AuthState::Accepted ? AuthResultCode::eAuthAccepted
                                                     : AuthResultCode::eAuthRejected,
            .reason = "auth completed"});
    runtime::broadcast(resolvers, cached);
  }

  void
  OutboundHandshake::FailPendingAuth(AuthResult result)
  {
    if (authState == AuthState::Accepted or authState == AuthState::Rejected)
      return;
    authState = AuthState::None;
    authResult.reset();
    auto resolvers = std::move(authResolvers);
    authResolvers.clear();
    runtime::broadcast(resolvers, result);
  }

  runtime::Task<AuthResult>
  OutboundHandshake::AsyncSendAuth(
      Endpoint* endpoint, const Address& remoteAddr, const GenIntroFn& genIntro)
  {
    auto completedResult = [this]() -> AuthResult {
      if (authResult)
        return *authResult;
      return AuthResult{
          .code = authState == AuthState::Accepted ? AuthResultCode::eAuthAccepted
                                                   : AuthResultCode::eAuthRejected,
          .reason = "auth completed"};
    };

    if (authState == AuthState::Accepted or authState == AuthState::Rejected)
      co_return completedResult();

    if (authState == AuthState::None)
    {
      const auto maybe = endpoint->MaybeGetAuthInfoForEndpoint(remoteAddr);
      if (not maybe)
        co_return AuthResult{.code = AuthResultCode::eAuthAccepted, .reason = "no auth needed"};
      if (generatedIntro)
        co_return AuthResult{
            .code = AuthResultCode::eAuthFailed, .reason = "intro already generated without auth"};
      const std::span<const byte_t> authdata{
          reinterpret_cast<const byte_t*>(maybe->token.data()), maybe->token.size()};
      // Initiate auth before registering a waiter so a synchronous completion updates
      // authState/authResult without re-entrantly resuming this coroutine frame.
      genIntro(authdata, ProtocolType::Auth);
      if (authState == AuthState::Accepted or authState == AuthState::Rejected)
        co_return completedResult();
      if (authState == AuthState::None)
        co_return AuthResult{.code = AuthResultCode::eAuthFailed, .reason = "failed to send auth"};
    }

    co_return co_await runtime::Waiter<AuthResult>{
        .resolvers = authResolvers,
        .resolver = {.status = {.code = AuthResultCode::eAuthFailed, .reason = "unknown reason"}}};
  }

  void
  OutboundHandshake::AsyncGenIntro(
      std::span<const byte_t> payload,
      ProtocolType t,
      Endpoint* endpoint,
      IDataHandler* dataHandler,
      const ServiceInfo& remoteIdent,
      const IntroSet& currentIntroSet,
      const Introduction& remoteIntro,
      const ConvoTag& convoTag,
      path::Path_ptr path,
      std::string_view ownerName,
      std::shared_ptr<void> selfRef,
      SendFrameFn sendFrame)
  {
    if (generatedIntro)
    {
      log::warning(
          logcat, "{} dropping packet as we are not fully handshaked right now", ownerName);
      return;
    }
    if (remoteIntro.router.IsZero())
    {
      log::warning(logcat, "{} dropping intro frame we have no intro ready yet", ownerName);
      return;
    }
    if (path == nullptr)
    {
      log::error(
          logcat,
          "{} has no path to {} when we should have had one",
          ownerName,
          remoteIntro.router);
      return;
    }

    auto frame = std::make_shared<ProtocolFrame>();
    frame->Clear();
    auto ex = std::make_shared<AsyncKeyExchange>(
        endpoint->Loop(),
        remoteIdent,
        endpoint->GetIdentity(),
        currentIntroSet.sntrupKey,
        remoteIntro,
        dataHandler,
        convoTag,
        t);

    ex->msg.PutBuffer(payload);
    ex->msg.introReply = path->intro;
    frame->F = ex->msg.introReply.pathID;
    frame->R = 0;
    generatedIntro = true;
    if (t == ProtocolType::Auth)
      authState = AuthState::Pending;
    // ensure we have a sender put for this convo tag
    dataHandler->PutSenderFor(convoTag, currentIntroSet.addressKeys, false);

    auto& epActor = endpoint->actor();
    auto epRef = endpoint->GetSelf();
    const auto latency = remoteIntro.latency;
    epActor.dispatch(
        [this,
         self = std::move(selfRef),
         ep = std::move(epRef),
         endpoint,
         &epActor,
         p = std::move(path),
         keyex = std::move(ex),
         f = std::move(frame),
         proto = t,
         latency,
         send = std::move(sendFrame)]() mutable -> runtime::Task<void> {
          (void)ep;
          (void)self;
          auto encrypted = co_await keyex->EncryptAsync(endpoint->Router(), std::move(f));
          co_await epActor.invoke(
              [this, &encrypted, &p, &proto, &epActor, &send, endpoint, latency]()
                  -> runtime::Task<void> {
                if (not encrypted or not send(std::move(encrypted), p))
                {
                  generatedIntro = false;
                  if (proto == ProtocolType::Auth)
                    FailPendingAuth(
                        AuthResult{
                            .code = AuthResultCode::eAuthFailed,
                            .reason = "failed to send auth intro"});
                  co_return;
                }
                co_await endpoint->Loop()->sleep(latency, epActor);
                if (not epActor.on_actor())
                  co_return;
                sentIntro = true;
              });
        });

    log::info(logcat, "{} send intro frame T={}", ownerName, convoTag);
  }

}  // namespace llarp::service
