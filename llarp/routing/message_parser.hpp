#pragma once

#include <llarp/runtime/task.hpp>
#include <llarp/util/buffer.hpp>

#include <memory>

namespace llarp
{
  struct AbstractRouter;
  struct PathID_t;
}  // namespace llarp

namespace llarp::routing
{
  struct IMessage;
  struct IMessageHandler;

  struct InboundMessageParser
  {
    InboundMessageParser();
    ~InboundMessageParser();

    runtime::Task<bool>
    ParseMessageBuffer(
        std::span<const byte_t> buf,
        IMessageHandler* handler,
        const PathID_t& from,
        AbstractRouter* r,
        byte_t tunnel_flags = 0);
  };
}  // namespace llarp::routing
