#pragma once

#include <llarp/path/path.hpp>
#include <llarp/runtime/task.hpp>
#include <llarp/runtime/waiter.hpp>
#include <llarp/service/auth.hpp>
#include <llarp/service/convotag.hpp>
#include <llarp/service/protocol_type.hpp>
#include <llarp/util/types.hpp>

#include <cstdint>
#include <functional>
#include <memory>
#include <optional>
#include <span>
#include <string_view>
#include <vector>

namespace llarp::service
{
  struct Address;
  struct Endpoint;
  struct IDataHandler;
  struct IntroSet;
  struct Introduction;
  struct ProtocolFrame;
  struct ServiceInfo;

  /// Manages outbound hidden-service intro generation, send state, and auth
  /// negotiation / waiter resolution.
  struct OutboundHandshake
  {
    enum class AuthState : uint8_t
    {
      None,
      Pending,
      Accepted,
      Rejected,
    };

    using SendFrameFn = std::function<bool(std::shared_ptr<ProtocolFrame>, path::Path_ptr)>;
    using GenIntroFn = std::function<void(std::span<const byte_t>, ProtocolType)>;

    AuthState authState = AuthState::None;
    std::optional<AuthResult> authResult;
    std::vector<runtime::Resolver<AuthResult>*> authResolvers;
    bool generatedIntro = false;
    bool sentIntro = false;

    OutboundHandshake() = default;
    ~OutboundHandshake();

    bool
    AwaitingAuth() const noexcept;

    bool
    IntroGenerated() const noexcept;

    bool
    IntroSent() const noexcept;

    void
    ResolveAuth(AuthResult result);

    void
    FailPendingAuth(AuthResult result);

    runtime::Task<AuthResult>
    AsyncSendAuth(Endpoint* endpoint, const Address& remoteAddr, const GenIntroFn& genIntro);

    void
    AsyncGenIntro(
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
        SendFrameFn sendFrame);
  };

}  // namespace llarp::service
