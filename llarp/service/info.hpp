#pragma once

#include <llarp/constants/proto.hpp>
#include <llarp/crypto/types.hpp>
#include <llarp/service/address.hpp>
#include <llarp/service/vanity.hpp>

#include <optional>

namespace llarp::serialize
{
  class BEncode;
}

namespace llarp::service
{
  struct ServiceInfo
  {
   private:
    PubKey enckey{};
    PubKey signkey{};
    mutable Address m_CachedAddr{};

   public:
    VanityNonce vanity{};
    uint64_t version = llarp::constants::proto_version;

    void
    RandomizeVanity()
    {
      ::randombytes(vanity.data(), vanity.size());
    }

    bool
    Verify(std::span<const byte_t> payload, const Signature& sig) const;

    const PubKey&
    EncryptionPublicKey() const
    {
      if (::sodium_is_zero(m_CachedAddr.data(), m_CachedAddr.size()))
      {
        AlignedBuffer<32> cached{};
        CalculateAddress(cached);
        m_CachedAddr = cached.data();
      }
      return enckey;
    }

    bool
    Update(const byte_t* sign, const byte_t* enc, const std::optional<VanityNonce>& nonce = {});

    bool
    operator==(const ServiceInfo& other) const
    {
      return enckey == other.enckey && signkey == other.signkey && version == other.version
          && vanity == other.vanity;
    }

    bool
    operator!=(const ServiceInfo& other) const
    {
      return !(*this == other);
    }

    bool
    operator<(const ServiceInfo& other) const
    {
      return Addr() < other.Addr();
    }

    std::string
    ToString() const;

    /// .loki address
    std::string
    Name() const;

    bool
    UpdateAddr();

    const Address&
    Addr() const
    {
      if (m_CachedAddr.IsZero())
      {
        AlignedBuffer<32> cached{};
        CalculateAddress(cached);
        m_CachedAddr = cached.data();
      }
      return m_CachedAddr;
    }

    /// calculate our address
    bool
    CalculateAddress(std::array<byte_t, 32>& data) const;

    friend class llarp::serialize::BEncode;
  };
}  // namespace llarp::service

template <>
constexpr inline bool llarp::IsToStringFormattable<llarp::service::ServiceInfo> = true;
