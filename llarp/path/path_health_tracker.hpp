#pragma once

#include <llarp/router_id.hpp>
#include <llarp/runtime/actor.hpp>
#include <llarp/runtime/task.hpp>
#include <llarp/util/types.hpp>

#include <optional>
#include <span>
#include <unordered_map>
#include <vector>

namespace llarp::path
{
  /// Tracks which relays failed to build over each other for clients.
  /// A relay is treated as invalid only after an elevated number of distinct
  /// relays fail to build over it inside the tracking window.
  class PathBuildFailureTracker
  {
   public:
    static constexpr auto Window = 10min;
    static constexpr size_t DistinctRelayThreshold = 4;

    explicit PathBuildFailureTracker(runtime::Actor& actor);

    /// Record a failed path build. `failedAt` is the hop implicated by the
    /// status reply when that hop is known.
    /// Returns relays that became invalid because of this failure.
    runtime::Task<std::vector<RouterID>>
    RecordFailure(
        std::span<const RouterID> hops, std::optional<RouterID> failedAt, llarp_time_t now);

    /// Return true if this relay is currently marked invalid.
    runtime::Task<bool>
    IsInvalid(const RouterID& relay, llarp_time_t now);

    /// Drop expired failure observations and invalid marks.
    runtime::Task<void>
    Decay(llarp_time_t now);

    runtime::Actor&
    Actor() noexcept;

    const runtime::Actor&
    Actor() const noexcept;

   private:
    void
    PrunePeers(std::unordered_map<RouterID, llarp_time_t>& peers, llarp_time_t now);

    void
    DecayNow(llarp_time_t now);

    /// Record that `peer` failed to build over `relay`.
    /// Returns true if this observation caused `relay` to become invalid.
    bool
    NoteFailedBuildOver(const RouterID& relay, const RouterID& peer, llarp_time_t now);

    runtime::Actor& m_Actor;
    std::unordered_map<RouterID, std::unordered_map<RouterID, llarp_time_t>> m_FailedOver;
    std::unordered_map<RouterID, llarp_time_t> m_Invalid;
  };
}  // namespace llarp::path
