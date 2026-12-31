#include <llarp/util/alloc.h>
#include <llarp/path/path_health_tracker.hpp>

namespace llarp::path
{
  PathBuildFailureTracker::PathBuildFailureTracker(runtime::Actor& actor) : m_Actor{actor}
  {}

  void
  PathBuildFailureTracker::PrunePeers(
      std::unordered_map<RouterID, llarp_time_t>& peers, llarp_time_t now)
  {
    for (auto itr = peers.begin(); itr != peers.end();)
    {
      if (now >= itr->second and (now - itr->second) >= Window)
        itr = peers.erase(itr);
      else
        ++itr;
    }
  }

  void
  PathBuildFailureTracker::DecayNow(llarp_time_t now)
  {
    for (auto itr = m_Invalid.begin(); itr != m_Invalid.end();)
    {
      if (now >= itr->second and (now - itr->second) >= Window)
        itr = m_Invalid.erase(itr);
      else
        ++itr;
    }

    for (auto itr = m_FailedOver.begin(); itr != m_FailedOver.end();)
    {
      PrunePeers(itr->second, now);
      if (itr->second.empty())
        itr = m_FailedOver.erase(itr);
      else
        ++itr;
    }
  }

  bool
  PathBuildFailureTracker::NoteFailedBuildOver(
      const RouterID& relay, const RouterID& peer, llarp_time_t now)
  {
    if (relay == peer)
      return false;
    if (m_Invalid.count(relay) != 0)
      return false;

    auto& peers = m_FailedOver[relay];
    PrunePeers(peers, now);
    peers[peer] = now;

    if (peers.size() < DistinctRelayThreshold)
      return false;

    m_Invalid[relay] = now;
    m_FailedOver.erase(relay);
    return true;
  }

  runtime::Task<void>
  PathBuildFailureTracker::Decay(llarp_time_t now)
  {
    co_await m_Actor.invoke([this, now]() { DecayNow(now); });
  }

  runtime::Task<std::vector<RouterID>>
  PathBuildFailureTracker::RecordFailure(
      std::span<const RouterID> hops, std::optional<RouterID> failedAt, llarp_time_t now)
  {
    co_return co_await m_Actor.invoke([this, hops, failedAt, now]() -> std::vector<RouterID> {
      DecayNow(now);

      std::vector<RouterID> becameInvalid;
      auto note = [&](const RouterID& relay, const RouterID& peer) {
        if (NoteFailedBuildOver(relay, peer, now))
          becameInvalid.push_back(relay);
      };

      if (hops.size() < 2)
        return becameInvalid;

      if (failedAt)
      {
        std::optional<size_t> failedIndex;
        for (size_t idx = 0; idx < hops.size(); ++idx)
        {
          if (hops[idx] == *failedAt)
          {
            failedIndex = idx;
            break;
          }
        }

        if (failedIndex and *failedIndex > 0)
        {
          const auto& previous = hops[*failedIndex - 1];
          // The previous hop failed to build over the implicated relay.
          note(*failedAt, previous);
        }
      }

      return becameInvalid;
    });
  }

  runtime::Task<bool>
  PathBuildFailureTracker::IsInvalid(const RouterID& relay, llarp_time_t now)
  {
    co_return co_await m_Actor.invoke([this, relay, now]() -> bool {
      DecayNow(now);
      return m_Invalid.count(relay) != 0;
    });
  }

  runtime::Actor&
  PathBuildFailureTracker::Actor() noexcept
  {
    return m_Actor;
  }

  const runtime::Actor&
  PathBuildFailureTracker::Actor() const noexcept
  {
    return m_Actor;
  }
}  // namespace llarp::path
