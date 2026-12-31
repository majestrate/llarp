#include <llarp/service/endpoint_auth.hpp>
#include <llarp/service/protocol.hpp>

#include <utility>

namespace llarp::service
{
  void
  AuthManager::SetPolicy(std::shared_ptr<IAuthPolicy> authPolicy)
  {
    policy = std::move(authPolicy);
  }

  bool
  AuthManager::HasPolicy() const noexcept
  {
    return policy != nullptr;
  }

  void
  AuthManager::SetAuthInfo(Address remote, AuthInfo info)
  {
    if (info.token.empty())
    {
      remoteAuthInfos.erase(remote);
      return;
    }
    remoteAuthInfos[remote] = std::move(info);
  }

  std::optional<AuthInfo>
  AuthManager::MaybeGetAuthInfo(const Address& remote) const
  {
    const auto itr = remoteAuthInfos.find(remote);
    if (itr == remoteAuthInfos.end())
      return std::nullopt;
    return itr->second;
  }

  runtime::Task<std::optional<AuthResult>>
  AuthManager::ProcessAuthMessage(std::shared_ptr<ProtocolMessage> msg, const EventLoop_ptr& loop)
  {
    if (policy)
    {
      if (policy->AsyncAuthPending(msg->tag))
        co_return std::nullopt;
      // Do one authentication attempt and drop everything else.
      co_return co_await policy->AuthenticateAsync(std::move(msg));
    }
    co_await loop->schedule();
    co_return AuthResult{.code = AuthResultCode::eAuthAccepted, .reason = "OK"};
  }

}  // namespace llarp::service
