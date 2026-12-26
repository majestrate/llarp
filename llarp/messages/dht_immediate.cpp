#include <llarp/util/alloc.h>
#include <llarp/messages/dht_immediate.hpp>

#include <llarp/router/abstractrouter.hpp>

namespace llarp
{
  void
  DHTImmediateMessage::Clear()
  {
    msgs.clear();
    version = 0;
  }

  runtime::Task<bool>
  DHTImmediateMessage::HandleMessage(AbstractRouter* router) const
  {
    DHTImmediateMessage reply;
    reply.session = session;
    bool result = true;
    auto& logicActor = router->logicActor();
    for (auto& msg : msgs)
    {
      result &= co_await msg->HandleMessage(router->dht(), reply.msgs);
      if (not co_await logicActor.schedule())
        co_return false;
    }
    if (reply.msgs.size())
    {
      if (result)
      {
        co_await router->QueueToOrQueue(session->GetPubKey(), reply);
      }
    }
    co_return true;
  }

  const char*
  DHTImmediateMessage::Name() const
  {
    return "DHTImmediate";
  }
}  // namespace llarp
