#include <llarp/util/alloc.h>
#include "dht_immediate.hpp"

#include <llarp/router/abstractrouter.hpp>

namespace llarp
{
  void
  DHTImmediateMessage::Clear()
  {
    msgs.clear();
    version = 0;
  }

  bool
  DHTImmediateMessage::DecodeKey(std::span<const byte_t> key, std::span<const byte_t>& buf)
  {
    if (llarp::span_starts_with(key, "m"))
      return llarp::dht::DecodeMesssageList(dht::Key_t(session->GetPubKey()), buf, msgs);
    if (llarp::span_starts_with(key, "v"))
    {
      if (!bencode_read_integer(buf, &version))
        return false;
      return version == llarp::constants::proto_version;
    }
    // bad key
    return false;
  }

  bool
  DHTImmediateMessage::BEncode(std::span<byte_t>& buf) const
  {
    if (!bencode_start_dict(buf))
      return false;

    // message type
    if (!bencode_write_bytestring(buf, "a", 1))
      return false;
    if (!bencode_write_bytestring(buf, "m", 1))
      return false;

    // dht messages
    if (!bencode_write_bytestring(buf, "m", 1))
      return false;
    // begin list
    if (!bencode_start_list(buf))
      return false;
    for (const auto& msg : msgs)
    {
      if (!msg->BEncode(buf))
        return false;
    }
    // end list
    if (!bencode_end(buf))
      return false;

    // protocol version
    if (!bencode_write_uint64_entry(buf, "v", 1, llarp::constants::proto_version))
      return false;

    return bencode_end(buf);
  }

  runtime::Task<bool>
  DHTImmediateMessage::HandleMessage(AbstractRouter* router) const
  {
    DHTImmediateMessage reply;
    reply.session = session;
    bool result = true;
    for (auto& msg : msgs)
    {
      result &= co_await msg->HandleMessage(router->dht(), reply.msgs);
      if (not co_await router->logicActor().schedule())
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
}  // namespace llarp
