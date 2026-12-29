#pragma once

#include <llarp/messages/link_message.hpp>
#include <llarp/routing/handler.hpp>
#include <llarp/routing/message.hpp>

namespace llarp
{
  struct DiscardMessage final : public ILinkMessage
  {
    DiscardMessage();
    DiscardMessage(const DiscardMessage&);
    DiscardMessage(DiscardMessage&&) noexcept;
    DiscardMessage&
    operator=(const DiscardMessage&);
    DiscardMessage&
    operator=(DiscardMessage&&) noexcept;
    ~DiscardMessage() override;

    void
    Clear() override;

    const char*
    Name() const override;

    runtime::Task<bool>
    HandleMessage(AbstractRouter* /*router*/) override;
  };
}  // namespace llarp

namespace llarp::routing
{
  struct DataDiscardMessage final : public IMessage
  {
    PathID_t P;

    DataDiscardMessage() = default;

    DataDiscardMessage(const PathID_t& dst, uint64_t s);

    void
    Clear() override;

    runtime::Task<bool>
    HandleMessage(IMessageHandler* h, AbstractRouter* r) override;
  };
}  // namespace llarp::routing
