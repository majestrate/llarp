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
    RandomizeVanity();

    bool
    Verify(std::span<const byte_t> payload, const Signature& sig) const;

    const PubKey&
    EncryptionPublicKey() const;

    bool
    Update(const PubKey& sign, const PubKey& enc, const std::optional<VanityNonce>& nonce = {});

    bool
    operator==(const ServiceInfo& other) const;

    bool
    operator!=(const ServiceInfo& other) const;

    bool
    operator<(const ServiceInfo& other) const;

    std::string
    ToString() const;

    /// .loki address
    std::string
    Name() const;

    bool
    UpdateAddr();

    const Address&
    Addr() const;

    /// calculate our address
    bool
    CalculateAddress(std::array<byte_t, 32>& data) const;

    friend class llarp::serialize::BEncode;
  };
}  // namespace llarp::service

template <>
constexpr inline bool llarp::IsToStringFormattable<llarp::service::ServiceInfo> = true;
