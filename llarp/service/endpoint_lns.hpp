#pragma once

#include <llarp/net/ip_range.hpp>
#include <llarp/router_id.hpp>
#include <llarp/service/address.hpp>
#include <llarp/service/auth.hpp>
#include <llarp/service/lns_tracker.hpp>
#include <llarp/util/decaying_hashtable.hpp>
#include <llarp/util/time.hpp>

#include <functional>
#include <optional>
#include <string>
#include <unordered_map>
#include <utility>
#include <variant>

namespace llarp::service
{
  /// Owns LNS name caching, in-flight LNS single-flight deduplication, and
  /// startup LNS exit/auth mappings for an Endpoint.
  struct LNSResolver
  {
    using NameCache = util::
        DecayingHashTable<std::string, std::variant<Address, RouterID>, std::hash<std::string>>;
    using StartupMapping = std::pair<std::optional<IPRange>, std::optional<AuthInfo>>;
    using StartupMappingMap = std::unordered_map<std::string, StartupMapping>;

    NameCache nameCache;
    LNSLookupTracker tracker;
    StartupMappingMap startupMappings;

    void
    Decay(llarp_time_t now);

    void
    CancelAll();

    std::optional<LNSLookupTracker::Addr_t>
    GetCached(const std::string& name) const;

    std::optional<LNSLookupTracker::Addr_t>
    HydrateCache(const std::string& name, std::optional<LNSLookupTracker::Addr_t> result);

    bool
    HasExitMapping() const noexcept;
  };

}  // namespace llarp::service
