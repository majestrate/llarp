#pragma once

#include <llarp/messages/link_message.hpp>

#include <vector>

namespace llarp::dht
{
  struct IMessage;
}  // namespace llarp::dht

namespace llarp
{
  struct DHTImmediateMessage final : public ILinkMessage
  {
    DHTImmediateMessage();
    DHTImmediateMessage(DHTImmediateMessage&&) noexcept;
    DHTImmediateMessage&
    operator=(DHTImmediateMessage&&) noexcept;
    ~DHTImmediateMessage() override;

    std::vector<std::unique_ptr<dht::IMessage>> msgs;

    runtime::Task<bool>
    HandleMessage(AbstractRouter* router) override;

    void
    Clear() override;

    const char*
    Name() const override;
  };
}  // namespace llarp
