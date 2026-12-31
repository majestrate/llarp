#pragma once

#include <llarp/dht/message.hpp>
#include <llarp/routing/message_header.hpp>

#include <vector>

namespace llarp::routing
{
  struct DHTMessage final : public MessageHeader
  {
    std::vector<llarp::dht::Message> M;
    uint64_t V = 0;

    runtime::Task<bool>
    HandleMessage(IMessageHandler* h, AbstractRouter* r);

    void
    Clear();
  };
}  // namespace llarp::routing
