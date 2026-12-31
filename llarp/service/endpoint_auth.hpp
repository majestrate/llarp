#pragma once

#include <llarp/ev/ev.hpp>
#include <llarp/runtime/task.hpp>
#include <llarp/service/address.hpp>
#include <llarp/service/auth.hpp>
#include <llarp/service/protocol.hpp>

#include <memory>
#include <optional>
#include <unordered_map>

namespace llarp::service
{
  /// Owns per-Endpoint authentication policy and outbound remote AuthInfo tokens.
  struct AuthManager
  {
    std::shared_ptr<IAuthPolicy> policy;
    std::unordered_map<Address, AuthInfo> remoteAuthInfos;

    void
    SetPolicy(std::shared_ptr<IAuthPolicy> authPolicy);

    bool
    HasPolicy() const noexcept;

    void
    SetAuthInfo(Address remote, AuthInfo info);

    std::optional<AuthInfo>
    MaybeGetAuthInfo(const Address& remote) const;

    runtime::Task<std::optional<AuthResult>>
    ProcessAuthMessage(std::shared_ptr<ProtocolMessage> msg, const EventLoop_ptr& loop);
  };

}  // namespace llarp::service
