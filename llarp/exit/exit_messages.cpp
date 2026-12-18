#include <llarp/util/alloc.h>
#include "exit_messages.hpp"

#include <llarp/crypto/crypto.hpp>
#include <llarp/routing/handler.hpp>

namespace llarp
{
  namespace routing
  {
    bool
    ObtainExitMessage::Sign(const llarp::SecretKey& sk)
    {
      std::array<byte_t, 1024> tmp;
      auto buf_storage = std::span<byte_t>(tmp);
      auto buf = buf_storage;
      I = seckey_topublic(sk);
      Z.Zero();
      if (!BEncode(buf))
      {
        return false;
      }
      buf = llarp::span_consumed(buf_storage, buf);
      return CryptoManager::instance()->sign(Z, sk, buf);
    }

    bool
    ObtainExitMessage::Verify() const
    {
      std::array<byte_t, 1024> tmp;
      auto buf_storage = std::span<byte_t>(tmp);
      auto buf = buf_storage;
      ObtainExitMessage copy;
      copy = *this;
      copy.Z.Zero();
      if (!copy.BEncode(buf))
      {
        return false;
      }
      // rewind buffer
      buf = llarp::span_consumed(buf_storage, buf);
      return CryptoManager::instance()->verify(I, buf, Z);
    }

    bool
    ObtainExitMessage::BEncode(std::span<byte_t>& buf) const
    {
      if (!bencode_start_dict(buf))
        return false;
      if (!BEncodeWriteDictMsgType(buf, "A", "O"))
        return false;
      if (!BEncodeWriteDictArray("B", B, buf))
        return false;
      if (!BEncodeWriteDictInt("E", E, buf))
        return false;
      if (!BEncodeWriteDictEntry("I", I, buf))
        return false;
      if (!BEncodeWriteDictInt("S", S, buf))
        return false;
      if (!BEncodeWriteDictInt("T", T, buf))
        return false;
      if (!BEncodeWriteDictInt("V", version, buf))
        return false;
      if (!BEncodeWriteDictArray("W", W, buf))
        return false;
      if (!BEncodeWriteDictInt("X", X, buf))
        return false;
      if (!BEncodeWriteDictEntry("Z", Z, buf))
        return false;
      return bencode_end(buf);
    }

    bool
    ObtainExitMessage::DecodeKey(std::span<const byte_t> k, std::span<const byte_t>& buf)
    {
      bool read = false;
      if (!BEncodeMaybeReadDictList("B", B, read, k, buf))
        return false;
      if (!BEncodeMaybeReadDictInt("E", E, read, k, buf))
        return false;
      if (!BEncodeMaybeReadDictEntry("I", I, read, k, buf))
        return false;
      if (!BEncodeMaybeReadDictInt("S", S, read, k, buf))
        return false;
      if (!BEncodeMaybeReadDictInt("T", T, read, k, buf))
        return false;
      if (!BEncodeMaybeReadDictInt("V", version, read, k, buf))
        return false;
      if (!BEncodeMaybeReadDictList("W", W, read, k, buf))
        return false;
      if (!BEncodeMaybeReadDictInt("X", X, read, k, buf))
        return false;
      if (!BEncodeMaybeReadDictEntry("Z", Z, read, k, buf))
        return false;
      return read;
    }

    bool
    ObtainExitMessage::HandleMessage(IMessageHandler* h, AbstractRouter* r) const
    {
      return h->HandleObtainExitMessage(*this, r);
    }

    bool
    GrantExitMessage::BEncode(std::span<byte_t>& buf) const
    {
      if (!bencode_start_dict(buf))
        return false;
      if (!BEncodeWriteDictMsgType(buf, "A", "G"))
        return false;
      if (!BEncodeWriteDictInt("S", S, buf))
        return false;
      if (!BEncodeWriteDictInt("T", T, buf))
        return false;
      if (!BEncodeWriteDictInt("V", version, buf))
        return false;
      if (!BEncodeWriteDictEntry("Y", Y, buf))
        return false;
      if (!BEncodeWriteDictEntry("Z", Z, buf))
        return false;
      return bencode_end(buf);
    }

    bool
    GrantExitMessage::DecodeKey(std::span<const byte_t> k, std::span<const byte_t>& buf)
    {
      bool read = false;
      if (!BEncodeMaybeReadDictInt("S", S, read, k, buf))
        return false;
      if (!BEncodeMaybeReadDictInt("T", T, read, k, buf))
        return false;
      if (!BEncodeMaybeReadDictInt("V", version, read, k, buf))
        return false;
      if (!BEncodeMaybeReadDictEntry("Y", Y, read, k, buf))
        return false;
      if (!BEncodeMaybeReadDictEntry("Z", Z, read, k, buf))
        return false;
      return read;
    }

    bool
    GrantExitMessage::Verify(const llarp::PubKey& pk) const
    {
      std::array<byte_t, 512> tmp;
      auto buf_storage = std::span<byte_t>(tmp);
      auto buf = buf_storage;
      GrantExitMessage copy;
      copy = *this;
      copy.Z.Zero();
      if (!copy.BEncode(buf))
        return false;
      buf = llarp::span_consumed(buf_storage, buf);
      return CryptoManager::instance()->verify(pk, buf, Z);
    }

    bool
    GrantExitMessage::Sign(const llarp::SecretKey& sk)
    {
      std::array<byte_t, 512> tmp;
      auto buf_storage = std::span<byte_t>(tmp);
      auto buf = buf_storage;
      Z.Zero();
      Randomize(Y);
      if (!BEncode(buf))
        return false;
      buf = llarp::span_consumed(buf_storage, buf);
      return CryptoManager::instance()->sign(Z, sk, buf);
    }

    bool
    GrantExitMessage::HandleMessage(IMessageHandler* h, AbstractRouter* r) const
    {
      return h->HandleGrantExitMessage(*this, r);
    }

    bool
    RejectExitMessage::BEncode(std::span<byte_t>& buf) const
    {
      if (!bencode_start_dict(buf))
        return false;
      if (!BEncodeWriteDictMsgType(buf, "A", "J"))
        return false;
      if (!BEncodeWriteDictInt("B", B, buf))
        return false;
      if (!BEncodeWriteDictList("R", R, buf))
        return false;
      if (!BEncodeWriteDictInt("S", S, buf))
        return false;
      if (!BEncodeWriteDictInt("T", T, buf))
        return false;
      if (!BEncodeWriteDictInt("V", version, buf))
        return false;
      if (!BEncodeWriteDictEntry("Y", Y, buf))
        return false;
      if (!BEncodeWriteDictEntry("Z", Z, buf))
        return false;
      return bencode_end(buf);
    }

    bool
    RejectExitMessage::DecodeKey(std::span<const byte_t> k, std::span<const byte_t>& buf)
    {
      bool read = false;
      if (!BEncodeMaybeReadDictInt("B", B, read, k, buf))
        return false;
      if (!BEncodeMaybeReadDictList("R", R, read, k, buf))
        return false;
      if (!BEncodeMaybeReadDictInt("S", S, read, k, buf))
        return false;
      if (!BEncodeMaybeReadDictInt("T", T, read, k, buf))
        return false;
      if (!BEncodeMaybeReadDictInt("V", version, read, k, buf))
        return false;
      if (!BEncodeMaybeReadDictEntry("Y", Y, read, k, buf))
        return false;
      if (!BEncodeMaybeReadDictEntry("Z", Z, read, k, buf))
        return false;
      return read;
    }

    bool
    RejectExitMessage::Sign(const llarp::SecretKey& sk)
    {
      std::array<byte_t, 512> tmp;
      auto buf_storage = std::span<byte_t>(tmp);
      auto buf = buf_storage;
      Z.Zero();
      Randomize(Y);
      if (!BEncode(buf))
        return false;
      buf = llarp::span_consumed(buf_storage, buf);
      return CryptoManager::instance()->sign(Z, sk, buf);
    }

    bool
    RejectExitMessage::Verify(const llarp::PubKey& pk) const
    {
      std::array<byte_t, 512> tmp;
      auto buf_storage = std::span<byte_t>(tmp);
      auto buf = buf_storage;
      RejectExitMessage copy;
      copy = *this;
      copy.Z.Zero();
      if (!copy.BEncode(buf))
        return false;
      buf = llarp::span_consumed(buf_storage, buf);
      return CryptoManager::instance()->verify(pk, buf, Z);
    }

    bool
    RejectExitMessage::HandleMessage(IMessageHandler* h, AbstractRouter* r) const
    {
      return h->HandleRejectExitMessage(*this, r);
    }

    bool
    UpdateExitMessage::BEncode(std::span<byte_t>& buf) const
    {
      if (!bencode_start_dict(buf))
        return false;
      if (!BEncodeWriteDictMsgType(buf, "A", "V"))
        return false;
      if (!BEncodeWriteDictEntry("P", P, buf))
        return false;
      if (!BEncodeWriteDictInt("S", S, buf))
        return false;
      if (!BEncodeWriteDictInt("T", T, buf))
        return false;
      if (!BEncodeWriteDictInt("V", version, buf))
        return false;
      if (!BEncodeWriteDictEntry("Z", Z, buf))
        return false;
      return bencode_end(buf);
    }

    bool
    UpdateExitMessage::DecodeKey(std::span<const byte_t> k, std::span<const byte_t>& buf)
    {
      bool read = false;
      if (!BEncodeMaybeReadDictInt("S", S, read, k, buf))
        return false;
      if (!BEncodeMaybeReadDictInt("T", T, read, k, buf))
        return false;
      if (!BEncodeMaybeReadDictInt("V", version, read, k, buf))
        return false;
      if (!BEncodeMaybeReadDictEntry("P", P, read, k, buf))
        return false;
      if (!BEncodeMaybeReadDictEntry("Z", Z, read, k, buf))
        return false;
      return read;
    }

    bool
    UpdateExitMessage::Verify(const llarp::PubKey& pk) const

    {
      std::array<byte_t, 512> tmp;
      auto buf_storage = std::span<byte_t>(tmp);
      auto buf = buf_storage;
      UpdateExitMessage copy;
      copy = *this;
      copy.Z.Zero();
      if (!copy.BEncode(buf))
        return false;
      buf = llarp::span_consumed(buf_storage, buf);
      return CryptoManager::instance()->verify(pk, buf, Z);
    }

    bool
    UpdateExitMessage::Sign(const llarp::SecretKey& sk)
    {
      std::array<byte_t, 512> tmp;
      auto buf_storage = std::span<byte_t>(tmp);
      auto buf = buf_storage;
      Randomize(Y);
      if (!BEncode(buf))
        return false;
      buf = llarp::span_consumed(buf_storage, buf);
      return CryptoManager::instance()->sign(Z, sk, buf);
    }

    bool
    UpdateExitMessage::HandleMessage(IMessageHandler* h, AbstractRouter* r) const
    {
      return h->HandleUpdateExitMessage(*this, r);
    }

    bool
    UpdateExitVerifyMessage::BEncode(std::span<byte_t>& buf) const
    {
      if (!bencode_start_dict(buf))
        return false;
      if (!BEncodeWriteDictMsgType(buf, "A", "V"))
        return false;
      if (!BEncodeWriteDictInt("S", S, buf))
        return false;
      if (!BEncodeWriteDictInt("T", T, buf))
        return false;
      if (!BEncodeWriteDictInt("V", version, buf))
        return false;
      return bencode_end(buf);
    }

    bool
    UpdateExitVerifyMessage::DecodeKey(std::span<const byte_t> k, std::span<const byte_t>& buf)
    {
      bool read = false;
      if (!BEncodeMaybeReadDictInt("S", S, read, k, buf))
        return false;
      if (!BEncodeMaybeReadDictInt("T", T, read, k, buf))
        return false;
      if (!BEncodeMaybeReadDictInt("V", version, read, k, buf))
        return false;
      return read;
    }

    bool
    UpdateExitVerifyMessage::HandleMessage(IMessageHandler* h, AbstractRouter* r) const
    {
      return h->HandleUpdateExitVerifyMessage(*this, r);
    }

    bool
    CloseExitMessage::BEncode(std::span<byte_t>& buf) const
    {
      if (!bencode_start_dict(buf))
        return false;
      if (!BEncodeWriteDictMsgType(buf, "A", "C"))
        return false;
      if (!BEncodeWriteDictInt("S", S, buf))
        return false;
      if (!BEncodeWriteDictInt("V", version, buf))
        return false;
      if (!BEncodeWriteDictEntry("Y", Y, buf))
        return false;
      if (!BEncodeWriteDictEntry("Z", Z, buf))
        return false;
      return bencode_end(buf);
    }

    bool
    CloseExitMessage::DecodeKey(std::span<const byte_t> k, std::span<const byte_t>& buf)
    {
      bool read = false;
      if (!BEncodeMaybeReadDictInt("S", S, read, k, buf))
        return false;
      if (!BEncodeMaybeReadDictInt("V", version, read, k, buf))
        return false;
      if (!BEncodeMaybeReadDictEntry("Y", Y, read, k, buf))
        return false;
      if (!BEncodeMaybeReadDictEntry("Z", Z, read, k, buf))
        return false;
      return read;
    }

    bool
    CloseExitMessage::Verify(const llarp::PubKey& pk) const
    {
      std::array<byte_t, 512> tmp;
      auto buf_storage = std::span<byte_t>(tmp);
      auto buf = buf_storage;
      CloseExitMessage copy;
      copy = *this;
      copy.Z.Zero();
      if (!copy.BEncode(buf))
        return false;
      buf = llarp::span_consumed(buf_storage, buf);
      return CryptoManager::instance()->verify(pk, buf, Z);
    }

    bool
    CloseExitMessage::Sign(const llarp::SecretKey& sk)
    {
      std::array<byte_t, 512> tmp;
      auto buf_storage = std::span<byte_t>(tmp);
      auto buf = buf_storage;
      Z.Zero();
      Randomize(Y);
      if (!BEncode(buf))
        return false;
      buf = llarp::span_consumed(buf_storage, buf);
      return CryptoManager::instance()->sign(Z, sk, buf);
    }

    bool
    CloseExitMessage::HandleMessage(IMessageHandler* h, AbstractRouter* r) const
    {
      return h->HandleCloseExitMessage(*this, r);
    }
  }  // namespace routing
}  // namespace llarp
