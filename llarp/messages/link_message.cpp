#include <llarp/messages/link_message.hpp>

namespace llarp
{
  uint16_t
  ILinkMessage::Priority() const
  {
    return 1;
  }
}  // namespace llarp
