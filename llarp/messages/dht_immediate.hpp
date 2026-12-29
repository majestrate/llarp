#pragma once

#include <llarp/dht/message.hpp>
#include <llarp/messages/link_message.hpp>

#include <vector>

namespace llarp
{
  struct DHTImmediateMessage final : public ILinkMessage
  {
    DHTImmediateMessage() = default;
    DHTImmediateMessage(DHTImmediateMessage&&) = default;
    ~DHTImmediateMessage() override = default;

    std::vector<std::unique_ptr<dht::IMessage>> msgs;

    runtime::Task<bool>
    HandleMessage(AbstractRouter* router) const override;

    void
    Clear() override;

    const char*
    Name() const override;
  };
}  // namespace llarp
