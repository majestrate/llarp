#include <llarp/util/alloc.h>
#include <llarp/messages/dht_immediate.hpp>

#include <llarp/dht/message.hpp>
#include <llarp/router/abstractrouter.hpp>

namespace llarp
{
  DHTImmediateMessage::DHTImmediateMessage() = default;
  DHTImmediateMessage::DHTImmediateMessage(DHTImmediateMessage&&) noexcept = default;
  DHTImmediateMessage&
  DHTImmediateMessage::operator=(DHTImmediateMessage&&) noexcept = default;
  DHTImmediateMessage::~DHTImmediateMessage() = default;

  void
  DHTImmediateMessage::Clear()
  {
    msgs.clear();
    version = 0;
  }

  runtime::Task<bool>
  DHTImmediateMessage::HandleMessage(AbstractRouter* router)
  {
    DHTImmediateMessage reply;
    reply.session = session;
    bool result = true;
    auto& logicActor = router->logicActor();
    for (auto& msg : msgs)
    {
      const bool ok = co_await logicActor.invoke([&msg, router, &reply]() -> runtime::Task<bool> {
        co_return co_await msg->HandleMessage(router->dht(), reply.msgs);
      });
      if (not logicActor.on_actor())
        co_return false;
      result &= ok;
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
