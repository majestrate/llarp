#pragma once

#include <llarp/dht/message.hpp>
#include <llarp/messages/link_message_header.hpp>
#include <llarp/runtime/task.hpp>

#include <vector>

namespace llarp
{
  struct AbstractRouter;

  struct DHTImmediateMessage final : public LinkMessageHeader
  {
    DHTImmediateMessage();
    DHTImmediateMessage(DHTImmediateMessage&&) noexcept;
    DHTImmediateMessage&
    operator=(DHTImmediateMessage&&) noexcept;
    ~DHTImmediateMessage();

    std::vector<dht::Message> msgs;

    runtime::Task<bool>
    HandleMessage(AbstractRouter* router);

    void
    Clear();

    const char*
    Name() const;

    uint16_t
    Priority() const;
  };
}  // namespace llarp
