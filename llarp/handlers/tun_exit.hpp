#pragma once

#include <llarp/net/ip.hpp>
#include <llarp/net/ip_packet.hpp>
#include <llarp/net/ip_range.hpp>
#include <llarp/net/ip_range_map.hpp>
#include <llarp/net/traffic_policy.hpp>
#include <llarp/service/address.hpp>

#include <functional>
#include <optional>
#include <set>
#include <unordered_map>
#include <unordered_set>

namespace llarp::net
{
  class Platform;
}  // namespace llarp::net

namespace llarp::handlers::tun
{
  /// Owns TUN exit policy, advertised owned IP ranges, and IP->exit-endpoint selection cache.
  struct ExitRouter
  {
    std::optional<net::TrafficPolicy> trafficPolicy;
    std::set<IPRange> ownedRanges;
    std::unordered_map<net::ipv6addr_t, service::Address> exitIPToExitAddress;

    bool
    ShouldAllowTraffic(const net::IPPacket& pkt) const;

    bool
    MatchesInboundExit(const net::ipv6addr_t& src, const service::Address& fromAddr) const;

    std::optional<service::Address>
    ObtainExitAddressFor(
        const net::ipv6addr_t& ip,
        const net::Platform& net,
        const net::IPRangeMap<service::Address>& exitMap,
        std::function<service::Address(std::unordered_set<service::Address>)> exitSelectionStrat =
            nullptr);
  };

}  // namespace llarp::handlers::tun
