#include <llarp/util/alloc.h>
#include "path_transfer_message.hpp"

#include "handler.hpp"
#include <llarp/util/buffer.hpp>

namespace llarp
{
  namespace routing
  {
    bool
    PathTransferMessage::DecodeKey(std::span<const byte_t> key, std::span<const byte_t>& val)
    {
      bool read = false;
      if (!BEncodeMaybeReadDictEntry("P", P, read, key, val))
        return false;
      if (!BEncodeMaybeReadDictInt("S", S, read, key, val))
        return false;
      if (!BEncodeMaybeReadDictEntry("T", T, read, key, val))
        return false;
      if (!BEncodeMaybeReadDictInt("V", version, read, key, val))
        return false;
      if (!BEncodeMaybeReadDictEntry("Y", Y, read, key, val))
        return false;
      return read;
    }

    bool
    PathTransferMessage::BEncode(std::span<byte_t>& buf) const
    {
      if (!bencode_start_dict(buf))
        return false;
      if (!BEncodeWriteDictMsgType(buf, "A", "T"))
        return false;
      if (!BEncodeWriteDictEntry("P", P, buf))
        return false;

      if (!BEncodeWriteDictInt("S", S, buf))
        return false;

      if (!BEncodeWriteDictEntry("T", T, buf))
        return false;

      if (!BEncodeWriteDictInt("V", llarp::constants::proto_version, buf))
        return false;
      if (!BEncodeWriteDictEntry("Y", Y, buf))
        return false;

      return bencode_end(buf);
    }

    bool
    PathTransferMessage::HandleMessage(IMessageHandler* h, AbstractRouter* r) const
    {
      return h->HandlePathTransferMessage(*this, r);
    }

    size_t
    PathTransferMessage::overhead() const noexcept
    {
      return IMessage::overhead() + overhead_for(P) + overhead_for(T) + overhead_for(Y);
    }

  }  // namespace routing
}  // namespace llarp
