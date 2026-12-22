#pragma once

#include <llarp/runtime/task.hpp>
#include <llarp/util/buffer.hpp>

#include <memory>

namespace llarp
{
  struct AbstractRouter;
  struct PathID_t;

  namespace routing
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
          AbstractRouter* r);

     private:
      struct MessageHolder;

      std::unique_ptr<MessageHolder> m_Holder;
    };
  }  // namespace routing
}  // namespace llarp
