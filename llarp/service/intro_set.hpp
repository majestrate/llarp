#pragma once

#include <llarp/crypto/types.hpp>
#include <llarp/service/info.hpp>
#include <llarp/service/intro.hpp>
#include <llarp/service/tag.hpp>
#include <llarp/service/protocol_type.hpp>
#include <llarp/util/time.hpp>
#include <llarp/dns/srv_data.hpp>

#include <llarp/net/ip_range.hpp>
#include <llarp/net/traffic_policy.hpp>

#include <optional>
#include <algorithm>
#include <functional>
#include <iostream>
#include <stdexcept>
#include <string_view>
#include <vector>

namespace llarp::service
{
  constexpr std::size_t MAX_INTROSET_SIZE = 4096;
  // 10 seconds clock skew permitted for introset expiration
  constexpr llarp_time_t MAX_INTROSET_TIME_DELTA = 10s;

  enum class Capability : uint8_t
  {
    eCapPoly1305 = 1,
    eCapPolySNTRUP761 = 2,
    eCapPolyOSPFv3 = 3,
  };

  constexpr std::string_view
  CapabilityToString(Capability capability)
  {
    switch (capability)
    {
      case Capability::eCapPoly1305:
        return "poly1305";
      case Capability::eCapPolySNTRUP761:
        return "sntrup761";
      case Capability::eCapPolyOSPFv3:
        return "ospfv3";
    }
    throw std::invalid_argument{"invalid capability"};
  }

  constexpr std::optional<Capability>
  MaybeStringToCapability(std::string_view str) noexcept
  {
    if (str == "poly1305")
      return Capability::eCapPoly1305;
    if (str == "sntrup761")
      return Capability::eCapPolySNTRUP761;
    if (str == "ospfv3")
      return Capability::eCapPolyOSPFv3;
    return std::nullopt;
  }

  constexpr Capability
  StringToCapability(std::string_view str)
  {
    if (const auto cap = MaybeStringToCapability(str))
      return *cap;
    throw std::invalid_argument{"invalid capability string"};
  }

  struct IntroSet
  {
    ServiceInfo addressKeys;
    std::vector<Introduction> intros;
    std::vector<Capability> capabilities;
    PQPubKey sntrupKey;
    Tag topic;
    std::vector<llarp::dns::SRVTuple> SRVs;
    llarp_time_t timestampSignedAt = 0s;

    /// ethertypes we advertise that we speak
    std::vector<ProtocolType> supportedProtocols;
    /// aonnuce that these ranges are reachable via our endpoint
    /// only set when we support exit traffic ethertype is supported
    std::set<IPRange> ownedRanges;

    /// policies about traffic that we are willing to carry
    /// a protocol/range whitelist or blacklist
    /// only set when we support exit traffic ethertype
    std::optional<net::TrafficPolicy> exitTrafficPolicy;

    Signature signature;
    uint64_t version = llarp::constants::proto_version;

    bool
    OtherIsNewer(const IntroSet& other) const;

    std::string
    ToString() const;

    llarp_time_t
    GetNewestIntroExpiration() const;

    bool
    GetNewestIntro(Introduction& intro) const;

    bool
    HasExpiredIntros(llarp_time_t now) const;

    /// return true if any of our intros expires soon given a delta
    bool
    HasStaleIntros(llarp_time_t now, llarp_time_t delta) const;

    bool
    IsExpired(llarp_time_t now) const;

    std::vector<llarp::dns::SRVData>
    GetMatchingSRVRecords(std::string_view service_proto) const;

    bool
    Verify(llarp_time_t now) const;
  };

  bool
  operator<(const IntroSet& lhs, const IntroSet& rhs);

  bool
  operator==(const IntroSet& lhs, const IntroSet& rhs);

  bool
  operator!=(const IntroSet& lhs, const IntroSet& rhs);

  /// public version of the introset that is encrypted
  struct EncryptedIntroSet
  {
    using Payload_t = std::vector<byte_t>;

    PubKey derivedSigningKey;
    llarp_time_t signedAt = 0s;
    Payload_t introsetPayload;
    TunnelNonce nounce;
    std::optional<Tag> topic;
    Signature sig;

    bool
    Sign(const PrivateKey& k);

    bool
    IsExpired(llarp_time_t now) const;

    bool
    OtherIsNewer(const EncryptedIntroSet& other) const;

    /// verify signature and timestamp
    bool
    Verify(llarp_time_t now) const;

    std::string
    ToString() const;

    std::optional<IntroSet>
    MaybeDecrypt(const PubKey& rootKey) const;
  };

  bool
  operator<(const EncryptedIntroSet& lhs, const EncryptedIntroSet& rhs);

  bool
  operator==(const EncryptedIntroSet& lhs, const EncryptedIntroSet& rhs);

  bool
  operator!=(const EncryptedIntroSet& lhs, const EncryptedIntroSet& rhs);

}  // namespace llarp::service

template <>
constexpr inline bool llarp::IsToStringFormattable<llarp::service::IntroSet> = true;
template <>
constexpr inline bool llarp::IsToStringFormattable<llarp::service::EncryptedIntroSet> = true;
