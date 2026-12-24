#include <llarp/util/alloc.h>
#include <llarp/path/path_health_tracker.hpp>

namespace llarp::path
{
  PathBuildFailureTracker::PathBuildFailureTracker(runtime::Actor& actor) : m_Actor{actor}
  {}

  void
  PathBuildFailureTracker::PruneFailures(std::deque<llarp_time_t>& times, llarp_time_t now)
  {
    while (not times.empty() and now >= times.front() and (now - times.front()) >= Window)
      times.pop_front();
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

    for (auto itr = m_Failures.begin(); itr != m_Failures.end();)
    {
      PruneFailures(itr->second, now);
      if (itr->second.empty())
        itr = m_Failures.erase(itr);
      else
        ++itr;
    }
  }

  runtime::Task<void>
  PathBuildFailureTracker::Decay(llarp_time_t now)
  {
    if (not co_await m_Actor.schedule())
      co_return;
    DecayNow(now);
  }

  runtime::Task<bool>
  PathBuildFailureTracker::RecordFailure(const RouterID& relay, llarp_time_t now)
  {
    if (not co_await m_Actor.schedule())
      co_return false;

    DecayNow(now);

    if (m_Invalid.count(relay) != 0)
      co_return false;

    auto& times = m_Failures[relay];
    PruneFailures(times, now);
    times.push_back(now);

    if (times.size() < FailThreshold)
      co_return false;

    m_Invalid[relay] = now;
    m_Failures.erase(relay);
    co_return true;
  }

  runtime::Task<bool>
  PathBuildFailureTracker::IsInvalid(const RouterID& relay, llarp_time_t now)
  {
    if (not co_await m_Actor.schedule())
      co_return false;
    DecayNow(now);
    co_return m_Invalid.count(relay) != 0;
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
