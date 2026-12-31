#include <llarp/messages/discard.hpp>

namespace llarp
{
  DiscardMessage::DiscardMessage() : LinkMessageHeader()
  {}
  DiscardMessage::DiscardMessage(const DiscardMessage&) = default;
  DiscardMessage::DiscardMessage(DiscardMessage&&) noexcept = default;
  DiscardMessage&
  DiscardMessage::operator=(const DiscardMessage&) = default;
  DiscardMessage&
  DiscardMessage::operator=(DiscardMessage&&) noexcept = default;
  DiscardMessage::~DiscardMessage() = default;

  void
  DiscardMessage::Clear()
  {
    version = 0;
  }

  const char*
  DiscardMessage::Name() const
  {
    return "Discard";
  }

  uint16_t
  DiscardMessage::Priority() const
  {
    return 1;
  }

  runtime::Task<bool>
  DiscardMessage::HandleMessage(AbstractRouter* /*router*/)
  {
    return runtime::make_ready_task(true);
  }
}  // namespace llarp
