#pragma once

#include <llarp/routing/message_header.hpp>

namespace llarp::routing
{
  struct PathConfirmMessage final : public MessageHeader
  {
    llarp_time_t pathLifetime = 0s;
    llarp_time_t pathCreated = 0s;

    PathConfirmMessage() = default;
    PathConfirmMessage(llarp_time_t lifetime);

    runtime::Task<bool>
    HandleMessage(IMessageHandler* h, AbstractRouter* r);

    void
    Clear();
  };
}  // namespace llarp::routing
