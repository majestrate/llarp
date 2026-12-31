#pragma once

#include <optional>
#include <string>
#include <variant>

#include <llarp/router_id.hpp>
#include <llarp/runtime/single_flight.hpp>
#include <llarp/runtime/task.hpp>
#include <llarp/service/address.hpp>

namespace llarp::service
{
  using NameLookupResolver = runtime::Resolver<std::optional<std::variant<Address, RouterID>>>;

  /// Coalesces concurrent LNS lookups for the same name and tracks waiting callers.
  class LNSLookupTracker
  {
   public:
    using Addr_t = std::variant<Address, RouterID>;

   private:
    runtime::SingleFlight<std::string, std::optional<Addr_t>> m_PendingLookups;

   public:
    ~LNSLookupTracker();

    /// Return the result for `name`, coalescing concurrent callers so only the
    /// first caller awaits `lookup` (unstarted tasks for duplicate callers are dropped).
    runtime::Task<std::optional<Addr_t>>
    Lookup(std::string name, runtime::Task<std::optional<Addr_t>> lookup);

    /// resolve and clear all pending waiters with std::nullopt.
    void
    CancelAll();
  };
}  // namespace llarp::service
