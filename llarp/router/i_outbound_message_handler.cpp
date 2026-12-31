#include <llarp/router/i_outbound_message_handler.hpp>

namespace llarp
{
  void
  IOutboundMessageHandler::TriggerPump()
  {}

  OutboundQueueStats
  IOutboundMessageHandler::GetQueueStats() const
  {
    return {};
  }
}  // namespace llarp
