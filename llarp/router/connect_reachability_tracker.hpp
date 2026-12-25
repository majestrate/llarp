#pragma once

#include <llarp/router_id.hpp>
#include <llarp/runtime/actor.hpp>
#include <llarp/runtime/task.hpp>
#include <llarp/util/types.hpp>

#include <unordered_map>
#include <vector>

namespace llarp
{
  /// Tracks routers we have tried and failed to connect to.
  /// A router that stays unreachable for PurgeAge is eligible to have its RC removed.
  class ConnectReachabilityTracker
  {
   public:
    static constexpr auto PurgeAge = 1h;

    explicit ConnectReachabilityTracker(runtime::Actor& actor);

    /// Record a failed outbound connection attempt.
    /// The unreachable clock starts on the first failure after the last success.
    runtime::Task<void>
    RecordFailure(const RouterID& router, llarp_time_t now);

    /// Record a successful session so the router is no longer considered unreachable.
    runtime::Task<void>
    RecordSuccess(const RouterID& router);

    /// Return routers whose first unrecovered failure is at least PurgeAge old.
    /// Returned routers are dropped from the tracker.
    runtime::Task<std::vector<RouterID>>
    TakeExpired(llarp_time_t now);

    /// Return true if this router currently has an outstanding unreachable mark.
    runtime::Task<bool>
    IsUnreachable(const RouterID& router);

    runtime::Actor&
    Actor() noexcept;

    const runtime::Actor&
    Actor() const noexcept;

   private:
    runtime::Actor& m_Actor;
    std::unordered_map<RouterID, llarp_time_t> m_UnreachableSince;
  };
}  // namespace llarp
