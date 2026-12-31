#include <llarp/handlers/tun_exit.hpp>

#include <llarp/net/ip_packet.hpp>
#include <llarp/net/ip_range_map.hpp>
#include <llarp/net/net.hpp>
#include <llarp/crypto/crypto.hpp>

#include <iterator>
#include <utility>

namespace llarp::handlers::tun
{
  bool
  ExitRouter::ShouldAllowTraffic(const net::IPPacket& pkt) const
  {
    if (trafficPolicy)
    {
      if (not trafficPolicy->AllowsTraffic(pkt))
        return false;
    }
    return true;
  }

  bool
  ExitRouter::MatchesInboundExit(const net::ipv6addr_t& src, const service::Address& fromAddr) const
  {
    if (auto itr = exitIPToExitAddress.find(src); itr != exitIPToExitAddress.end())
      return itr->second == fromAddr;
    return false;
  }

  std::optional<service::Address>
  ExitRouter::ObtainExitAddressFor(
      const net::ipv6addr_t& ip,
      const net::Platform& net,
      const net::IPRangeMap<service::Address>& exitMap,
      std::function<service::Address(std::unordered_set<service::Address>)> exitSelectionStrat)
  {
    if (auto itr = exitIPToExitAddress.find(ip); itr != exitIPToExitAddress.end())
      return itr->second;

    const bool isBogon = net.IsBogonIP(ip);
    std::unordered_set<service::Address> candidates;
    for (const auto& entry : exitMap.FindAllEntries(ip))
    {
      if ((isBogon and net.IsBogonRange(entry.first) and entry.first.Contains(ip))
          or entry.first.Contains(ip))
        candidates.emplace(entry.second);
    }
    if (candidates.empty())
      return std::nullopt;
    if (not exitSelectionStrat)
    {
      exitSelectionStrat = [](std::unordered_set<service::Address> c) {
        auto itr = c.begin();
        std::advance(itr, llarp::randint() % c.size());
        return *itr;
      };
    }
    return exitIPToExitAddress.emplace(ip, exitSelectionStrat(std::move(candidates))).first->second;
  }

}  // namespace llarp::handlers::tun
