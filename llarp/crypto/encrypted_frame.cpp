#include <llarp/util/alloc.h>
#include <llarp/crypto/encrypted_frame.hpp>
#include <llarp/crypto/crypto.hpp>
#include <llarp/util/logging.hpp>
#include <llarp/util/mem.hpp>
#include <algorithm>

namespace llarp
{
  static auto logcat = log::Cat("crypto");

  EncryptedFrame::EncryptedFrame() : EncryptedFrame(EncryptedFrameBodySize)
  {}

  EncryptedFrame::EncryptedFrame(size_t sz)
      : Encrypted<EncryptedFrameSize>(
            std::min(sz, EncryptedFrameBodySize) + EncryptedFrameOverheadSize)
  {}

  void
  EncryptedFrame::Resize(size_t sz)
  {
    if (sz <= EncryptedFrameSize)
    {
      _sz = sz;
    }
  }

  bool
  EncryptedFrame::DoEncrypt(const SharedSecret& shared, bool noDH)
  {
    if (size() <= EncryptedFrameOverheadSize)
      return false;
    byte_t* hash = data();
    byte_t* noncePtr = hash + SHORTHASHSIZE;
    byte_t* pubkey = noncePtr + TUNNONCESIZE;
    byte_t* body = pubkey + PUBKEYSIZE;

    auto crypto = CryptoManager::instance();

    // if noDH flag, means key exchange has already taken place
    // in this case, set pubkey to random noise and choose a
    // random nonce here
    if (noDH)
    {
      crypto->randbytes(noncePtr, TUNNONCESIZE);
      crypto->randbytes(pubkey, PUBKEYSIZE);
    }

    TunnelNonce nonce{};
    std::ranges::copy(std::span{noncePtr, nonce.size()}, nonce.begin());

    auto buf = std::span<byte_t>{body, size() - EncryptedFrameOverheadSize};

    // encrypt body
    if (!crypto->xchacha20(buf, shared, nonce))
    {
      log::error(logcat, "encrypt failed");
      return false;
    }

    // generate message auth
    buf = std::span<byte_t>{noncePtr, size() - SHORTHASHSIZE};

    if (!crypto->hmac(hash, buf, shared))
    {
      log::error(logcat, "Failed to generate message auth");
      return false;
    }

    return true;
  }

  bool
  EncryptedFrame::EncryptInPlace(const SecretKey& ourSecretKey, const PubKey& otherPubkey)
  {
    if (size() <= EncryptedFrameOverheadSize)
      return false;

    // format of frame is
    // <32 bytes keyed hash of following data>
    // <32 bytes nonce>
    // <32 bytes pubkey>
    // <N bytes encrypted payload>
    //
    byte_t* hash = data();
    byte_t* noncePtr = hash + SHORTHASHSIZE;
    byte_t* pubkey = noncePtr + TUNNONCESIZE;

    SharedSecret shared{};

    auto crypto = CryptoManager::instance();

    // set our pubkey
    memcpy(pubkey, ourSecretKey.toPublic().data(), PUBKEYSIZE);
    // randomize nonce
    crypto->randbytes(noncePtr, TUNNONCESIZE);

    KeyExchangeNonce nonce{};
    std::ranges::copy(std::span{noncePtr, nonce.size()}, nonce.begin());

    // derive shared key
    if (!crypto->dh_client(shared, otherPubkey, ourSecretKey, nonce))
    {
      log::error(logcat, "DH failed");
      return false;
    }

    return DoEncrypt(shared, false);
  }

  bool
  EncryptedFrame::DoDecrypt(const SharedSecret& shared)
  {
    if (size() <= EncryptedFrameOverheadSize)
      return false;

    ShortHash hash{};
    std::ranges::copy(std::span{data(), hash.size()}, hash.begin());

    byte_t* noncePtr = data() + SHORTHASHSIZE;
    byte_t* body = data() + EncryptedFrameOverheadSize;

    TunnelNonce nonce{};
    std::ranges::copy(std::span{noncePtr, nonce.size()}, nonce.begin());

    auto crypto = CryptoManager::instance();

    std::span<byte_t> buf;
    buf = std::span<byte_t>{noncePtr, size() - SHORTHASHSIZE};

    ShortHash digest;
    if (!crypto->hmac(digest.data(), buf, shared))
    {
      log::error(logcat, "Digest failed");
      return false;
    }

    static_assert(digest.size() == hash.size());
    if (!ConstTimeEq(digest, hash))
    {
      log::error(logcat, "message authentication failed");
      return false;
    }

    buf = std::span<byte_t>{body, size() - EncryptedFrameOverheadSize};

    if (!crypto->xchacha20(buf, shared, nonce))
    {
      log::error(logcat, "decrypt failed");
      return false;
    }

    return true;
  }

  bool
  EncryptedFrame::DecryptInPlace(const SecretKey& ourSecretKey)
  {
    if (size() <= EncryptedFrameOverheadSize)
      return false;

    // format of frame is
    // <32 bytes keyed hash of following data>
    // <32 bytes nonce>
    // <32 bytes pubkey>
    // <N bytes encrypted payload>
    //
    byte_t* noncePtr = data() + SHORTHASHSIZE;

    KeyExchangeNonce nonce{};
    std::ranges::copy(std::span{noncePtr, nonce.size()}, nonce.begin());

    PubKey otherPubkey(noncePtr + TUNNONCESIZE);

    SharedSecret shared{};

    auto crypto = CryptoManager::instance();

    // use dh_server because we are not the creator of this message
    if (!crypto->dh_server(shared, otherPubkey, ourSecretKey, nonce))
    {
      log::error(logcat, "DH failed");
      return false;
    }

    return DoDecrypt(shared);
  }

  AsyncFrameDecrypter::AsyncFrameDecrypter(const SecretKey& secretkey) : seckey(secretkey)
  {}

  runtime::Task<std::optional<std::span<byte_t>>>
  AsyncFrameDecrypter::AsyncDecrypt(const EncryptedFrame& frame, runtime::Actor& worker)
  {
    target = frame;
    co_return co_await worker.invoke([this]() -> std::optional<std::span<byte_t>> {
      if (target.DecryptInPlace(seckey))
        return target.Buffer().subspan(EncryptedFrameOverheadSize);
      return std::nullopt;
    });
  }
}  // namespace llarp
