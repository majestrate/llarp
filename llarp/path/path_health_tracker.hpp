#pragma once

#include <llarp/router_id.hpp>
#include <llarp/runtime/actor.hpp>
#include <llarp/runtime/task.hpp>
#include <llarp/util/types.hpp>

#include <deque>
#include <unordered_map>

namespace llarp::path
{
  /// Tracks per-relay path build failures for clients.
  /// A relay that fails 20 or more path builds in 10 minutes is treated as invalid.
  class PathBuildFailureTracker
  {
   public:
    static constexpr auto Window = 10min;
    static constexpr size_t FailThreshold = 20;

    explicit PathBuildFailureTracker(runtime::Actor& actor);

    /// Record a path build failure attributed to this relay.
    /// Returns true if this failure caused the relay to become invalid.
    runtime::Task<bool>
    RecordFailure(const RouterID& relay, llarp_time_t now);

    /// Return true if this relay is currently marked invalid.
    runtime::Task<bool>
    IsInvalid(const RouterID& relay, llarp_time_t now);

    /// Drop expired failure timestamps and invalid marks.
    runtime::Task<void>
    Decay(llarp_time_t now);

    runtime::Actor&
    Actor() noexcept
    {
      return m_Actor;
    }

    const runtime::Actor&
    Actor() const noexcept
    {
      return m_Actor;
    }

   private:
    void
    PruneFailures(std::deque<llarp_time_t>& times, llarp_time_t now);

    void
    DecayNow(llarp_time_t now);

    runtime::Actor& m_Actor;
    std::unordered_map<RouterID, std::deque<llarp_time_t>> m_Failures;
    std::unordered_map<RouterID, llarp_time_t> m_Invalid;
  };
}  // namespace llarp::path
