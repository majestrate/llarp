#include <llarp/util/alloc.h>
#include <llarp/service/info.hpp>

#include <llarp/crypto/crypto.hpp>
#include <llarp/service/address.hpp>
#include <llarp/util/buffer.hpp>

#include <cassert>

#include <sodium/crypto_generichash.h>
#include <sodium/crypto_sign_ed25519.h>

namespace llarp::service
{
  bool
  ServiceInfo::Verify(std::span<const byte_t> payload, const Signature& sig) const
  {
    return CryptoManager::instance()->verify(signkey, payload, sig);
  }

  bool
  ServiceInfo::Update(
      const PubKey& sign, const PubKey& enc, const std::optional<VanityNonce>& nonce)
  {
    signkey = sign;
    enckey = enc;
    if (nonce)
    {
      vanity = *nonce;
    }
    m_CachedAddr.Zero();
    return UpdateAddr();
  }

  std::string
  ServiceInfo::Name() const
  {
    if (m_CachedAddr.IsZero())
    {
      std::array<byte_t, 32> data{};
      CalculateAddress(data);
      static_assert(decltype(m_CachedAddr)::SIZE == data.size());
      m_CachedAddr = data.data();
    }
    return m_CachedAddr.ToString();
  }

  bool
  ServiceInfo::CalculateAddress(std::array<byte_t, 32>& data) const
  {
    data = signkey.as_array();
    return true;
  }

  bool
  ServiceInfo::UpdateAddr()
  {
    if (m_CachedAddr.IsZero())
    {
      std::array<byte_t, 32> data{};
      if (not CalculateAddress(data))
        return false;
      static_assert(decltype(m_CachedAddr)::SIZE == data.size());
      m_CachedAddr = data.data();
    }
    return true;
  }

  void
  ServiceInfo::RandomizeVanity()
  {
    ::randombytes(vanity.data(), vanity.size());
  }

  const PubKey&
  ServiceInfo::EncryptionPublicKey() const
  {
    if (m_CachedAddr.IsZero())
    {
      AlignedBuffer<32> cached{};
      CalculateAddress(cached);
      m_CachedAddr = cached.data();
    }
    return enckey;
  }

  bool
  ServiceInfo::operator==(const ServiceInfo& other) const
  {
    return enckey == other.enckey && signkey == other.signkey && version == other.version
        && vanity == other.vanity;
  }

  bool
  ServiceInfo::operator!=(const ServiceInfo& other) const
  {
    return !(*this == other);
  }

  bool
  ServiceInfo::operator<(const ServiceInfo& other) const
  {
    return Addr() < other.Addr();
  }

  const Address&
  ServiceInfo::Addr() const
  {
    if (m_CachedAddr.IsZero())
    {
      AlignedBuffer<32> cached{};
      CalculateAddress(cached);
      m_CachedAddr = cached.data();
    }
    return m_CachedAddr;
  }

  std::string
  ServiceInfo::ToString() const
  {
    return fmt::format("[ServiceInfo e={} s={} v={} x={}]", enckey, signkey, version, vanity);
  }

}  // namespace llarp::service
