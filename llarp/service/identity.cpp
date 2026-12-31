#include <llarp/util/alloc.h>
#include <llarp/service/identity.hpp>

#include <llarp/config/key_manager.hpp>
#include <llarp/crypto/crypto.hpp>
#include <llarp/serialize.hpp>
#include <llarp/util/file.hpp>
#include <llarp/util/fs.hpp>
#include <sodium/crypto_sign_ed25519.h>
#include <algorithm>

namespace llarp::service
{
  void
  Identity::Clear()
  {
    signkey.Zero();
    enckey.Zero();
    pq.Zero();
    derivedSignKey.Zero();
    Zero(vanity);
  }

  void
  Identity::RegenerateKeys()
  {
    auto crypto = CryptoManager::instance();
    crypto->identity_keygen(signkey);
    crypto->encryption_keygen(enckey);
    pub.Update(signkey.toPublic(), enckey.toPublic());
    crypto->pqe_keygen(pq);
    if (not crypto->derive_subkey_private(derivedSignKey, signkey, 1))
    {
      throw std::runtime_error("failed to derive subkey");
    }
  }

  bool
  Identity::KeyExchange(
      path_dh_func dh,
      SharedSecret& result,
      const ServiceInfo& other,
      const KeyExchangeNonce& N) const
  {
    return dh(result, other.EncryptionPublicKey(), enckey, N);
  }

  bool
  Identity::Sign(Signature& sig, std::span<const byte_t> buf) const
  {
    return CryptoManager::instance()->sign(sig, signkey, buf);
  }

  void
  Identity::EnsureKeys(fs::path fname, bool needBackup)
  {
    // make sure we are empty
    Clear();

    std::array<byte_t, 4096> tmp;

    // this can throw
    bool exists = fs::exists(fname);

    if (exists and needBackup)
    {
      KeyManager::backupFileByMoving(fname);
      exists = false;
    }

    // check for file
    if (!exists)
    {
      auto storage = std::span<byte_t>{tmp};
      auto buf = storage;
      // regen and encode
      RegenerateKeys();
      try
      {
        serialize::Encode(buf, *this);
      }
      catch (const std::exception&)
      {
        throw std::length_error("failed to encode new identity");
      }
      const auto sz = llarp::span_consumed(storage, buf).size();
      // write
      try
      {
        if (util::EnsurePrivateFile(fname))
          throw std::runtime_error{fmt::format("failed to create private file {}", fname)};
        util::dump_file(fname, tmp.data(), sz);
        if (util::EnsurePrivateFile(fname))
          throw std::runtime_error{fmt::format("failed to set private permissions on {}", fname)};
      }
      catch (const std::exception& e)
      {
        throw std::runtime_error{fmt::format("failed to write {}: {}", fname, e.what())};
      }
      return;
    }

    if (not fs::is_regular_file(fname))
    {
      throw std::invalid_argument{fmt::format("{} is not a regular file", fname)};
    }

    // read file
    size_t read_sz = 0;
    try
    {
      read_sz = util::slurp_file(fname, tmp.data(), tmp.size());
    }
    catch (const std::length_error&)
    {
      throw std::length_error{"service identity too big"};
    }
    // (don't catch io error exceptions)
    {
      auto buf = std::span<const byte_t>{tmp.data(), read_sz};
      try
      {
        serialize::Decode(buf, *this);
      }
      catch (const std::exception&)
      {
        throw std::length_error{"could not decode service identity"};
      }
    }
    auto crypto = CryptoManager::instance();

    // ensure that the encryption key is set
    if (enckey.IsZero())
      crypto->encryption_keygen(enckey);

    // also ensure the ntru key is set
    if (pq.IsZero())
      crypto->pqe_keygen(pq);

    std::optional<VanityNonce> van;
    if (not IsZero(vanity))
      van = vanity;
    // update pubkeys
    pub.Update(signkey.toPublic(), enckey.toPublic(), van);
    if (not crypto->derive_subkey_private(derivedSignKey, signkey, 1))
    {
      throw std::runtime_error("failed to derive subkey");
    }
    if (util::EnsurePrivateFile(fname))
      throw std::runtime_error{fmt::format("failed to set private permissions on {}", fname)};
  }

  std::optional<EncryptedIntroSet>
  Identity::EncryptAndSignIntroSet(const IntroSet& other_i, llarp_time_t now) const
  {
    EncryptedIntroSet encrypted;

    if (other_i.intros.empty())
      return std::nullopt;
    IntroSet i{other_i};
    Randomize(encrypted.nounce);
    // set timestamp
    // TODO: round to nearest 1000 ms
    i.timestampSignedAt = now;
    encrypted.signedAt = now;
    // set service info
    i.addressKeys = pub;
    // set public encryption key
    std::ranges::copy(std::span{pq_keypair_to_public(pq), i.sntrupKey.size()}, i.sntrupKey.begin());
    std::array<byte_t, MAX_INTROSET_SIZE> tmp{};
    auto buf_storage = std::span<byte_t>{tmp};
    auto buf = buf_storage;
    try
    {
      serialize::Encode(buf, i);
    }
    catch (const std::exception&)
    {
      return std::nullopt;
    }
    // rewind and resize buffer
    buf = llarp::span_consumed(buf_storage, buf);
    const SharedSecret k{i.addressKeys.Addr().data()};
    CryptoManager::instance()->xchacha20(buf, k, encrypted.nounce);
    encrypted.introsetPayload.assign(buf.begin(), buf.end());

    if (not encrypted.Sign(derivedSignKey))
      return std::nullopt;
    return encrypted;
  }

  bool
  operator==(const Identity& lhs, const Identity& rhs)
  {
    return std::tie(lhs.enckey, lhs.signkey, lhs.pq, lhs.version, lhs.vanity)
        == std::tie(rhs.enckey, rhs.signkey, rhs.pq, rhs.version, rhs.vanity);
  }
}  // namespace llarp::service
