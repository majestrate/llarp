#pragma once

#include <llarp/routing/message.hpp>

namespace llarp::routing
{
  struct PathConfirmMessage final : public IMessage
  {
    llarp_time_t pathLifetime = 0s;
    llarp_time_t pathCreated = 0s;

    PathConfirmMessage() = default;
    PathConfirmMessage(llarp_time_t lifetime);
    ~PathConfirmMessage() override = default;

    runtime::Task<bool>
    HandleMessage(IMessageHandler* h, AbstractRouter* r) const override;

    void
    Clear() override
    {
      pathLifetime = 0s;
      pathCreated = 0s;
      version = 0;
    }
  };
}  // namespace llarp::routing
