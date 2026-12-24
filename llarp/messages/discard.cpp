#include <llarp/messages/discard.hpp>

namespace llarp
{
  DiscardMessage::DiscardMessage() : ILinkMessage()
  {}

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

  runtime::Task<bool>
  DiscardMessage::HandleMessage(AbstractRouter* /*router*/) const
  {
    return runtime::make_ready_task(true);
  }
}  // namespace llarp

namespace llarp::routing
{
  DataDiscardMessage::DataDiscardMessage(const PathID_t& dst, uint64_t s) : P(dst)
  {
    S = s;
    version = llarp::constants::proto_version;
  }

  void
  DataDiscardMessage::Clear()
  {
    version = 0;
  }

  runtime::Task<bool>
  DataDiscardMessage::HandleMessage(IMessageHandler* h, AbstractRouter* r) const
  {
    co_return co_await h->HandleDataDiscardMessage(*this, r);
  }
}  // namespace llarp::routing
