#pragma once

#include <llarp/dht/message.hpp>
#include <llarp/routing/message.hpp>

#include <vector>

namespace llarp::routing
{
  struct DHTMessage final : public IMessage
  {
    std::vector<llarp::dht::IMessage::Ptr_t> M;
    uint64_t V = 0;

    ~DHTMessage() override = default;

    runtime::Task<bool>
    HandleMessage(IMessageHandler* h, AbstractRouter* r) const override;

    void
    Clear() override
    {
      M.clear();
      V = 0;
    }
  };
}  // namespace llarp::routing
