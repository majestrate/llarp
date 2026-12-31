#include <llarp/util/alloc.h>
#include <llarp/routing/path_confirm_message.hpp>

#include <llarp/routing/handler.hpp>
#include <llarp/util/time.hpp>

namespace llarp::routing
{
  PathConfirmMessage::PathConfirmMessage(llarp_time_t lifetime)
      : pathLifetime(lifetime), pathCreated(time_now_ms())
  {}

  runtime::Task<bool>
  PathConfirmMessage::HandleMessage(IMessageHandler* h, AbstractRouter* r)
  {
    if (not h)
      return runtime::make_ready_task(false);
    return h->HandlePathConfirmMessage(*this, r);
  }

  void
  PathConfirmMessage::Clear()
  {
    pathLifetime = 0s;
    pathCreated = 0s;
    version = 0;
  }

}  // namespace llarp::routing
