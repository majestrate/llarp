#include <llarp/util/alloc.h>
#include <llarp/routing/path_latency_message.hpp>

#include <llarp/routing/handler.hpp>

namespace llarp::routing
{
  PathLatencyMessage::PathLatencyMessage() = default;

  runtime::Task<bool>
  PathLatencyMessage::HandleMessage(IMessageHandler* h, AbstractRouter* r)
  {
    if (not h)
      return runtime::make_ready_task(false);
    return h->HandlePathLatencyMessage(*this, r);
  }

  void
  PathLatencyMessage::Clear()
  {
    T = 0;
    L = 0;
    version = 0;
  }

}  // namespace llarp::routing
