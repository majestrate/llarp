#pragma once

#include "link_message.hpp"
#include <llarp/routing/handler.hpp>
#include <llarp/routing/message.hpp>
#include <llarp/util/bencode.hpp>

namespace llarp
{
  struct DiscardMessage final : public ILinkMessage
  {
    DiscardMessage() : ILinkMessage()
    {}

    bool
    BEncode(std::span<byte_t>& buf) const override
    {
      if (!bencode_start_dict(buf))
        return false;
      if (!bencode_write_bytestring(buf, "a", 1))
        return false;
      if (!bencode_write_bytestring(buf, "x", 1))
        return false;
      return bencode_end(buf);
    }

    void
    Clear() override
    {
      version = 0;
    }

    const char*
    Name() const override
    {
      return "Discard";
    }

    bool
    DecodeKey(std::span<const byte_t> key, std::span<const byte_t>& buf) override
    {
      if (llarp::span_starts_with(key, "a"))
      {
        std::span<const byte_t> strbuf;
        if (!bencode_read_string(buf, strbuf))
          return false;
        if (strbuf.size() != 1)
          return false;
        return strbuf.front() == 'x';
      }
      return false;
    }

    runtime::Task<bool>
    HandleMessage(AbstractRouter* /*router*/) const override
    {
      co_return true;
    }
  };

  namespace routing
  {
    struct DataDiscardMessage final : public IMessage
    {
      PathID_t P;

      DataDiscardMessage() = default;

      DataDiscardMessage(const PathID_t& dst, uint64_t s) : P(dst)
      {
        S = s;
        version = llarp::constants::proto_version;
      }

      void
      Clear() override
      {
        version = 0;
      }

      runtime::Task<bool>
      HandleMessage(IMessageHandler* h, AbstractRouter* r) const override
      {
        co_return co_await h->HandleDataDiscardMessage(*this, r);
      }

      bool
      DecodeKey(std::span<const byte_t> k, std::span<const byte_t>& buf) override
      {
        bool read = false;
        if (!BEncodeMaybeReadDictEntry("P", P, read, k, buf))
          return false;
        if (!BEncodeMaybeReadDictInt("S", S, read, k, buf))
          return false;
        if (!BEncodeMaybeReadDictInt("V", version, read, k, buf))
          return false;
        return read;
      }

      bool
      BEncode(std::span<byte_t>& buf) const override
      {
        if (!bencode_start_dict(buf))
          return false;

        if (!BEncodeWriteDictMsgType(buf, "A", "D"))
          return false;
        if (!BEncodeWriteDictEntry("P", P, buf))
          return false;
        if (!BEncodeWriteDictInt("S", S, buf))
          return false;
        if (!BEncodeWriteDictInt("V", version, buf))
          return false;

        return bencode_end(buf);
      }
    };
  }  // namespace routing

}  // namespace llarp
