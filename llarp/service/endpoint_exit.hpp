#pragma once

#include <llarp/net/ip_range_map.hpp>
#include <llarp/router_id.hpp>
#include <llarp/service/address.hpp>

#include <set>
#include <string_view>

namespace llarp::service
{
  /// Owns exit-range mappings, exit-enabled state, and the snode blacklist for an Endpoint.
  struct ExitMapper
  {
    bool enabled = false;
    net::IPRangeMap<Address> exitMap;
    std::set<RouterID> snodeBlacklist;

    void
    MapRange(IPRange range, Address exit, std::string_view endpointName);

    bool
    HasMappedExits() const noexcept;

    bool
    ContainsExit(const Address& addr) const;

    void
    BlacklistSNode(RouterID snode);

    const std::set<RouterID>&
    SnodeBlacklist() const noexcept;
  };

}  // namespace llarp::service
