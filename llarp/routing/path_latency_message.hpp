#pragma once

#include <llarp/routing/message.hpp>

namespace llarp::routing
{
  struct PathLatencyMessage final : public IMessage
  {
    uint64_t T = 0;
    uint64_t L = 0;
    PathLatencyMessage();

    void
    Clear() override
    {
      T = 0;
      L = 0;
      version = 0;
    }

    runtime::Task<bool>
    HandleMessage(IMessageHandler* h, AbstractRouter* r) const override;
  };
}  // namespace llarp::routing
