#pragma once

#include <llarp/routing/message_header.hpp>

namespace llarp::routing
{
  struct PathLatencyMessage final : public MessageHeader
  {
    uint64_t T = 0;
    uint64_t L = 0;
    PathLatencyMessage();

    void
    Clear();

    runtime::Task<bool>
    HandleMessage(IMessageHandler* h, AbstractRouter* r);
  };
}  // namespace llarp::routing
