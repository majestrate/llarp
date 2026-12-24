#pragma once

#include <llarp/constants/proto.hpp>
#include <llarp/crypto/encrypted.hpp>
#include <llarp/crypto/types.hpp>
#include <llarp/runtime/actor.hpp>
#include <llarp/runtime/task.hpp>
#include <llarp/util/buffer.hpp>
#include <utility>
#include <llarp/util/mem.h>

namespace llarp
{
  static constexpr size_t EncryptedFrameOverheadSize = constants::encrypted_frame_overhead_size;
  static constexpr size_t EncryptedFrameBodySize = size_t{128} * 6;
  static constexpr size_t EncryptedFrameSize = EncryptedFrameOverheadSize + EncryptedFrameBodySize;

  struct EncryptedFrame : public Encrypted<EncryptedFrameSize>
  {
    EncryptedFrame();

    EncryptedFrame(size_t sz);

    void
    Resize(size_t sz);

    bool
    DoEncrypt(const SharedSecret& shared, bool noDH = false);

    bool
    DecryptInPlace(const SecretKey& seckey);

    bool
    DoDecrypt(const SharedSecret& shared);

    bool
    EncryptInPlace(const SecretKey& seckey, const PubKey& other);
  };

  struct AsyncFrameDecrypter
  {
    explicit AsyncFrameDecrypter(const SecretKey& secretkey);

    const SecretKey& seckey;
    EncryptedFrame target;

    runtime::Task<std::optional<std::span<byte_t>>>
    AsyncDecrypt(const EncryptedFrame& frame, runtime::Actor& worker);
  };
}  // namespace llarp
