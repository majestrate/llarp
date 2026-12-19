#include <llarp/util/alloc.h>
#include "path_latency_message.hpp"

#include "handler.hpp"
#include <llarp/util/bencode.hpp>

namespace llarp::routing
{
  PathLatencyMessage::PathLatencyMessage() = default;

  bool
  PathLatencyMessage::DecodeKey(std::span<const byte_t> key, std::span<const byte_t>& val)
  {
    bool read = false;
    if (!BEncodeMaybeReadDictInt("L", L, read, key, val))
      return false;
    if (!BEncodeMaybeReadDictInt("S", S, read, key, val))
      return false;
    if (!BEncodeMaybeReadDictInt("T", T, read, key, val))
      return false;
    return read;
  }

  bool
  PathLatencyMessage::BEncode(std::span<byte_t>& buf) const
  {
    if (!bencode_start_dict(buf))
      return false;
    if (!BEncodeWriteDictMsgType(buf, "A", "L"))
      return false;
    if (L)
    {
      if (!BEncodeWriteDictInt("L", L, buf))
        return false;
    }
    if (T)
    {
      if (!BEncodeWriteDictInt("T", T, buf))
        return false;
    }
    if (!BEncodeWriteDictInt("S", S, buf))
      return false;
    return bencode_end(buf);
  }

  runtime::Task<bool>
  PathLatencyMessage::HandleMessage(IMessageHandler* h, AbstractRouter* r) const
  {
    co_return h&& co_await h->HandlePathLatencyMessage(*this, r);
  }

}  // namespace llarp::routing
