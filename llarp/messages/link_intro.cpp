#include <llarp/util/alloc.h>
#include "link_intro.hpp"

#include <llarp/crypto/crypto.hpp>
#include <llarp/link/server.hpp>
#include <llarp/router_contact.hpp>
#include <llarp/router/abstractrouter.hpp>
#include <llarp/runtime/actor.hpp>
#include <llarp/util/bencode.h>
#include <llarp/util/logging.hpp>

namespace llarp
{
  bool
  LinkIntroMessage::DecodeKey(std::span<const byte_t> key, std::span<const byte_t>& buf)
  {
    if (llarp::span_starts_with(key, "a"))
    {
      std::span<const byte_t> strbuf;
      if (!bencode_read_string(buf, strbuf))
        return false;
      if (strbuf.size() != 1)
        return false;
      return strbuf.front() == 'i';
    }
    if (llarp::span_starts_with(key, "n"))
    {
      if (N.BDecode(buf))
        return true;
      llarp::LogWarn("failed to decode nonce in LIM");
      return false;
    }
    if (llarp::span_starts_with(key, "p"))
    {
      return bencode_read_integer(buf, &P);
    }
    if (llarp::span_starts_with(key, "r"))
    {
      if (rc.BDecode(buf))
        return true;
      llarp::LogWarn("failed to decode RC in LIM");
      llarp::DumpBuffer(buf);
      return false;
    }
    if (llarp::span_starts_with(key, "v"))
    {
      if (!bencode_read_integer(buf, &version))
        return false;
      if (version != llarp::constants::proto_version)
      {
        llarp::LogWarn(
            "llarp protocol version mismatch ", version, " != ", llarp::constants::proto_version);
        return false;
      }
      llarp::LogDebug("LIM version ", version);
      return true;
    }
    if (llarp::span_starts_with(key, "z"))
    {
      return Z.BDecode(buf);
    }

    llarp::LogWarn("invalid LIM key: ", *key.data());
    return false;
  }

  bool
  LinkIntroMessage::BEncode(std::span<byte_t>& buf) const
  {
    if (!bencode_start_dict(buf))
      return false;

    if (!bencode_write_bytestring(buf, "a", 1))
      return false;
    if (!bencode_write_bytestring(buf, "i", 1))
      return false;

    if (!bencode_write_bytestring(buf, "n", 1))
      return false;
    if (!N.BEncode(buf))
      return false;

    if (!bencode_write_bytestring(buf, "p", 1))
      return false;
    if (!bencode_write_uint64(buf, P))
      return false;

    if (!bencode_write_bytestring(buf, "r", 1))
      return false;
    if (!rc.BEncode(buf))
      return false;

    if (!bencode_write_uint64_entry(buf, "v", 1, llarp::constants::proto_version))
      return false;

    if (!bencode_write_bytestring(buf, "z", 1))
      return false;
    if (!Z.BEncode(buf))
      return false;

    return bencode_end(buf);
  }

  runtime::Task<bool>
  LinkIntroMessage::HandleMessage(AbstractRouter* /*router*/) const
  {
    co_return session != nullptr and co_await session->HandleLIM(*this);
  }

  void
  LinkIntroMessage::Clear()
  {
    P = 0;
    N.Zero();
    rc.Clear();
    Z.Zero();
    version = 0;
  }

  runtime::Task<bool>
  LinkIntroMessage::Sign(ILinkEventHandler& events)
  {
    Z.Zero();
    std::array<byte_t, MaxSize> tmp;
    auto buf_storage = std::span<byte_t>(tmp);
    auto buf = buf_storage;
    if (!BEncode(buf))
      co_return false;
    buf = llarp::span_consumed(buf_storage, buf);
    co_return co_await events.SignLinkBuffer(Z, buf);
  }

  runtime::Task<bool>
  LinkIntroMessage::Verify(runtime::Actor& worker) const
  {
    if (not co_await worker.schedule())
      co_return false;
    LinkIntroMessage copy;
    copy = *this;
    copy.Z.Zero();
    std::array<byte_t, MaxSize> tmp;
    auto buf_storage = std::span<byte_t>(tmp);
    auto buf = buf_storage;
    if (!copy.BEncode(buf))
      co_return false;
    buf = llarp::span_consumed(buf_storage, buf);
    // outer signature
    if (!CryptoManager::instance()->verify(rc.pubkey, buf, Z))
    {
      llarp::LogError("outer signature failure");
      co_return false;
    }
    // verify RC
    if (!rc.Verify(llarp::time_now_ms()))
    {
      llarp::LogError("invalid RC in link intro");
      co_return false;
    }
    co_return true;
  }

}  // namespace llarp
