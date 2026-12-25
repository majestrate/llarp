#include <llarp/router/connect_reachability_tracker.hpp>

namespace llarp
{
  ConnectReachabilityTracker::ConnectReachabilityTracker(runtime::Actor& actor) : m_Actor{actor}
  {}

  runtime::Task<void>
  ConnectReachabilityTracker::RecordFailure(const RouterID& router, llarp_time_t now)
  {
    if (not co_await m_Actor.schedule())
      co_return;
    m_UnreachableSince.try_emplace(router, now);
  }

  runtime::Task<void>
  ConnectReachabilityTracker::RecordSuccess(const RouterID& router)
  {
    if (not co_await m_Actor.schedule())
      co_return;
    m_UnreachableSince.erase(router);
  }

  runtime::Task<std::vector<RouterID>>
  ConnectReachabilityTracker::TakeExpired(llarp_time_t now)
  {
    if (not co_await m_Actor.schedule())
      co_return {};
    std::vector<RouterID> expired;
    for (auto itr = m_UnreachableSince.begin(); itr != m_UnreachableSince.end();)
    {
      if (now >= itr->second and (now - itr->second) >= PurgeAge)
      {
        expired.push_back(itr->first);
        itr = m_UnreachableSince.erase(itr);
      }
      else
        ++itr;
    }
    co_return expired;
  }

  runtime::Task<bool>
  ConnectReachabilityTracker::IsUnreachable(const RouterID& router)
  {
    if (not co_await m_Actor.schedule())
      co_return false;
    co_return m_UnreachableSince.count(router) != 0;
  }

  runtime::Actor&
  ConnectReachabilityTracker::Actor() noexcept
  {
    return m_Actor;
  }

  const runtime::Actor&
  ConnectReachabilityTracker::Actor() const noexcept
  {
    return m_Actor;
  }
}  // namespace llarp
