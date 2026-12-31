#include <llarp/messages/link_message.hpp>

namespace llarp
{
  ILinkMessage::ILinkMessage(const ILinkMessage&) = default;
  ILinkMessage::ILinkMessage(ILinkMessage&&) noexcept = default;
  ILinkMessage&
  ILinkMessage::operator=(const ILinkMessage&) = default;
  ILinkMessage&
  ILinkMessage::operator=(ILinkMessage&&) noexcept = default;

  uint16_t
  ILinkMessage::Priority() const
  {
    return 1;
  }
}  // namespace llarp
