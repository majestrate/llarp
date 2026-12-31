#include <llarp/util/alloc.h>
#include <llarp/routing/dht_message.hpp>

#include <llarp/dht/message.hpp>
#include <llarp/router/abstractrouter.hpp>
#include <llarp/routing/handler.hpp>
#include <llarp/serialize.hpp>

namespace llarp::routing
{
  /// 'h' here is either TransitHop or Path.
  /// TransitHop chains to dht::Context::RelayRequestForPath and is where the
  /// end of a path handles a client's DHT message Path handles the message
  /// (e.g. dht::HandleMessage()) in-place and is the case where a
  /// client receives a DHT message
  runtime::Task<bool>
  DHTMessage::HandleMessage(IMessageHandler* h, AbstractRouter* r)
  {
    // set source as us
    const llarp::dht::Key_t us(r->pubkey());
    for (auto& msg : M)
    {
      auto& hdr = dht::MessageHeaderOf(msg);
      hdr.From = us;
      hdr.pathID = from;
      if (not co_await h->HandleDHTMessage(msg, r))
        co_return false;
    }
    co_return true;
  }

  void
  DHTMessage::Clear()
  {
    M.clear();
    V = 0;
  }
}  // namespace llarp::routing

namespace llarp::serialize
{
  void
  BEncode::decode(bt_dict_consumer& in, routing::DHTMessage& msg)
  {
    if (not in.skip_until("A") or in.consume_string() != "M")
      throw bt_deserialize_invalid{"unexpected dht routing type"};
    if (in.skip_until("M"))
    {
      auto span = in.consume_list_data();
      dht::Key_t fromKey;
      fromKey.Zero();
      if (not dht::DecodeMesssageList(fromKey, span, msg.M, true))
        throw bt_deserialize_invalid{"dht routing message list"};
    }
    if (in.skip_until("S"))
      msg.S = in.consume_integer<uint64_t>();
    if (in.skip_until("V"))
      msg.V = in.consume_integer<uint64_t>();
  }
}  // namespace llarp::serialize
