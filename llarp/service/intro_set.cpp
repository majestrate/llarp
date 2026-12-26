#include <llarp/util/alloc.h>
#include <llarp/service/intro_set.hpp>
#include <llarp/crypto/crypto.hpp>
#include <llarp/path/path.hpp>
#include <llarp/serialize.hpp>
#include <llarp/util/logging.hpp>
#include <algorithm>

namespace llarp::service
{
  static auto logcat = log::Cat("service");

  bool
  EncryptedIntroSet::OtherIsNewer(const EncryptedIntroSet& other) const
  {
    return signedAt < other.signedAt;
  }

  std::string
  EncryptedIntroSet::ToString() const
  {
    return fmt::format(
        "[EncIntroSet d={} n={} s={} x=[{} bytes] z={}]",
        derivedSigningKey,
        nounce,
        signedAt.count(),
        introsetPayload.size(),
        sig);
  }

  std::optional<IntroSet>
  EncryptedIntroSet::MaybeDecrypt(const PubKey& root) const
  {
    if (not root.IsValidIdentity())
      return std::nullopt;
    SharedSecret k(root);
    IntroSet i;
    // xchacha20 writes, so the stored ciphertext is copied before decryption.
    std::vector<byte_t> payload = introsetPayload;
    std::span<byte_t> buf(payload);
    CryptoManager::instance()->xchacha20(buf, k, nounce);
    auto read = span_const_cast(buf);
    try
    {
      serialize::Decode(read, i);
    }
    catch (const std::exception&)
    {
      return std::nullopt;
    }
    return i;
  }

  bool
  EncryptedIntroSet::IsExpired(llarp_time_t now) const
  {
    return now >= signedAt + path::default_lifetime;
  }

  bool
  EncryptedIntroSet::Sign(const PrivateKey& k)
  {
    if (k.IsZero())
      return false;
    signedAt = llarp::time_now_ms();
    if (not k.toPublic(derivedSigningKey))
      return false;
    if (not derivedSigningKey.IsValidIdentity())
      return false;
    sig.Zero();
    std::array<byte_t, MAX_INTROSET_SIZE + 128> tmp;
    auto buf_storage = std::span<byte_t>(tmp);
    auto buf = buf_storage;
    try
    {
      serialize::Encode(buf, *this);
    }
    catch (const std::exception&)
    {
      return false;
    }
    buf = llarp::span_consumed(buf_storage, buf);
    if (not CryptoManager::instance()->sign(sig, k, buf))
      return false;
    log::debug(logcat, "signed encrypted introset: {}", *this);
    return true;
  }

  bool
  EncryptedIntroSet::Verify(llarp_time_t now) const
  {
    if (sig.IsZero() or not derivedSigningKey.IsValidIdentity())
      return false;
    if (IsExpired(now))
      return false;
    std::array<byte_t, MAX_INTROSET_SIZE + 128> tmp;
    auto buf_storage = std::span<byte_t>(tmp);
    auto buf = buf_storage;
    EncryptedIntroSet copy = *this;
    copy.sig.Zero();
    try
    {
      serialize::Encode(buf, copy);
    }
    catch (const std::exception&)
    {
      return false;
    }
    log::debug(logcat, "verify encrypted introset: {} sig = {}", copy, sig);
    buf = llarp::span_consumed(buf_storage, buf);
    return CryptoManager::instance()->verify(derivedSigningKey, buf, sig);
  }

  bool
  IntroSet::HasExpiredIntros(llarp_time_t now) const
  {
    for (const auto& intro : intros)
      if (now >= intro.expiresAt)
        return true;
    return false;
  }

  bool
  IntroSet::HasStaleIntros(llarp_time_t now, llarp_time_t delta) const
  {
    for (const auto& intro : intros)
      if (intro.ExpiresSoon(now, delta))
        return true;
    return false;
  }

  bool
  IntroSet::IsExpired(llarp_time_t now) const
  {
    return GetNewestIntroExpiration() < now;
  }

  std::vector<llarp::dns::SRVData>
  IntroSet::GetMatchingSRVRecords(std::string_view service_proto) const
  {
    std::vector<llarp::dns::SRVData> records;

    for (const auto& tuple : SRVs)
    {
      if (std::get<0>(tuple) == service_proto)
      {
        records.push_back(llarp::dns::SRVData::fromTuple(tuple));
      }
    }

    return records;
  }

  bool
  IntroSet::Verify(llarp_time_t now) const
  {
    std::array<byte_t, MAX_INTROSET_SIZE> tmp;
    auto buf_storage = std::span<byte_t>{tmp};
    auto buf = buf_storage;
    IntroSet copy;
    copy = *this;
    copy.signature.Zero();
    try
    {
      serialize::Encode(buf, copy);
    }
    catch (const std::exception&)
    {
      return false;
    }
    // rewind and resize buffer
    buf = llarp::span_consumed(buf_storage, buf);
    if (!addressKeys.Verify(buf, signature))
    {
      return false;
    }
    // valid timestamps
    // add max clock skew
    now += MAX_INTROSET_TIME_DELTA;
    for (const auto& intro : intros)
    {
      if (intro.expiresAt > now && intro.expiresAt - now > path::default_lifetime)
      {
        return false;
      }
    }
    return not IsExpired(now);
  }

  llarp_time_t
  IntroSet::GetNewestIntroExpiration() const
  {
    llarp_time_t maxTime = 0s;
    for (const auto& intro : intros)
      maxTime = std::max(intro.expiresAt, maxTime);
    return maxTime;
  }

  std::string
  IntroSet::ToString() const
  {
    return fmt::format(
        "[IntroSet addressKeys={} intros={{{}}} sntrupKey={} topic={} signedAt={} v={} sig={}]",
        addressKeys,
        fmt::format("{}", fmt::join(intros, ",")),
        sntrupKey,
        topic,
        timestampSignedAt.count(),
        version,
        signature);
  }

  bool
  IntroSet::OtherIsNewer(const IntroSet& other) const
  {
    return timestampSignedAt < other.timestampSignedAt;
  }

  bool
  operator<(const IntroSet& lhs, const IntroSet& rhs)
  {
    return lhs.addressKeys < rhs.addressKeys;
  }

  bool
  operator==(const IntroSet& lhs, const IntroSet& rhs)
  {
    return std::tie(
               lhs.addressKeys,
               lhs.intros,
               lhs.sntrupKey,
               lhs.timestampSignedAt,
               lhs.version,
               lhs.topic,
               lhs.signature)
        == std::tie(
               rhs.addressKeys,
               rhs.intros,
               rhs.sntrupKey,
               rhs.timestampSignedAt,
               rhs.version,
               rhs.topic,
               rhs.signature);
  }

  bool
  operator!=(const IntroSet& lhs, const IntroSet& rhs)
  {
    return !(lhs == rhs);
  }

  bool
  operator<(const EncryptedIntroSet& lhs, const EncryptedIntroSet& rhs)
  {
    return lhs.derivedSigningKey < rhs.derivedSigningKey;
  }

  bool
  operator==(const EncryptedIntroSet& lhs, const EncryptedIntroSet& rhs)
  {
    return std::tie(lhs.signedAt, lhs.derivedSigningKey, lhs.nounce, lhs.sig)
        == std::tie(rhs.signedAt, rhs.derivedSigningKey, rhs.nounce, rhs.sig);
  }

  bool
  operator!=(const EncryptedIntroSet& lhs, const EncryptedIntroSet& rhs)
  {
    return !(lhs == rhs);
  }
}  // namespace llarp::service
