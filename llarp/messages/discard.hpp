#pragma once

#include <llarp/messages/link_message.hpp>
#include <llarp/routing/handler.hpp>
#include <llarp/routing/message.hpp>

namespace llarp
{
  struct DiscardMessage final : public ILinkMessage
  {
    DiscardMessage() : ILinkMessage()
    {}

    void
    Clear() override
    {
      version = 0;
    }

    const char*
    Name() const override
    {
      return "Discard";
    }

    runtime::Task<bool>
    HandleMessage(AbstractRouter* /*router*/) const override
    {
      return runtime::make_ready_task(true);
    }
  };

  namespace routing
  {
    struct DataDiscardMessage final : public IMessage
    {
      PathID_t P;

      DataDiscardMessage() = default;

      DataDiscardMessage(const PathID_t& dst, uint64_t s) : P(dst)
      {
        S = s;
        version = llarp::constants::proto_version;
      }

      void
      Clear() override
      {
        version = 0;
      }

      runtime::Task<bool>
      HandleMessage(IMessageHandler* h, AbstractRouter* r) const override
      {
        co_return co_await h->HandleDataDiscardMessage(*this, r);
      }
    };
  }  // namespace routing

}  // namespace llarp
