#include <llarp/util/alloc.h>
#include <llarp/routing/path_latency_message.hpp>

#include <llarp/routing/handler.hpp>

namespace llarp::routing
{
  PathLatencyMessage::PathLatencyMessage() = default;

  runtime::Task<bool>
  PathLatencyMessage::HandleMessage(IMessageHandler* h, AbstractRouter* r) const
  {
    co_return h&& co_await h->HandlePathLatencyMessage(*this, r);
  }

}  // namespace llarp::routing
