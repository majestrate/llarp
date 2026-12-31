#include <llarp/messages/discard.hpp>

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
  DataDiscardMessage::HandleMessage(IMessageHandler* h, AbstractRouter* r)
  {
    return h->HandleDataDiscardMessage(*this, r);
  }
}  // namespace llarp::routing
