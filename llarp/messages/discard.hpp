#pragma once

#include <llarp/messages/link_message_header.hpp>
#include <llarp/routing/handler.hpp>
#include <llarp/routing/message_header.hpp>

namespace llarp
{
  struct AbstractRouter;

  struct DiscardMessage final : public LinkMessageHeader
  {
    DiscardMessage();
    DiscardMessage(const DiscardMessage&);
    DiscardMessage(DiscardMessage&&) noexcept;
    DiscardMessage&
    operator=(const DiscardMessage&);
    DiscardMessage&
    operator=(DiscardMessage&&) noexcept;
    ~DiscardMessage();

    void
    Clear();

    const char*
    Name() const;

    uint16_t
    Priority() const;

    runtime::Task<bool>
    HandleMessage(AbstractRouter* /*router*/);
  };
}  // namespace llarp

namespace llarp::routing
{
  struct DataDiscardMessage final : public MessageHeader
  {
    PathID_t P;

    DataDiscardMessage() = default;

    DataDiscardMessage(const PathID_t& dst, uint64_t s);

    void
    Clear();

    runtime::Task<bool>
    HandleMessage(IMessageHandler* h, AbstractRouter* r);
  };
}  // namespace llarp::routing
