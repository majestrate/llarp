#include <llarp/util/alloc.h>
#include <llarp/messages/dht_immediate.hpp>

#include <llarp/constants/proto.hpp>
#include <llarp/dht/message.hpp>
#include <llarp/link/session.hpp>
#include <llarp/router/abstractrouter.hpp>
#include <llarp/serialize.hpp>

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
    for (const auto& msg : msgs)
    {
      const bool ok = co_await logicActor.invoke([&msg, router, &reply]() -> runtime::Task<bool> {
        co_return co_await dht::HandleMessage(msg, router->dht(), reply.msgs);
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

  uint16_t
  DHTImmediateMessage::Priority() const
  {
    return 1;
  }
}  // namespace llarp

namespace llarp::serialize
{
  void
  BEncode::decode(bt_dict_consumer& in, DHTImmediateMessage& msg)
  {
    auto [key, value] = in.next_string();
    if (key != "a" or value.size() != 1 or value.front() != 'm')
      throw bt_deserialize_invalid{"unexpected link message type"};
    if (in.key() != "m")
      throw bt_deserialize_invalid{"dht immediate missing messages"};
    auto span = in.consume_list_data();
    const auto from = msg.session ? dht::Key_t{msg.session->GetPubKey()} : dht::Key_t{};
    if (not dht::DecodeMesssageList(from, span, msg.msgs))
      throw bt_deserialize_invalid{"dht immediate message list"};
    auto [vkey, vval] = in.next_integer<uint64_t>();
    if (vkey != "v" or vval != llarp::constants::proto_version)
      throw bt_deserialize_invalid{"unsupported link message version"};
    msg.version = vval;
    in.finish();
  }
}  // namespace llarp::serialize
