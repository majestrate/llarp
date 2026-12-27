#include <llarp/util/alloc.h>
#include <llarp/path/pathset.hpp>

#include <llarp/dht/messages/pubintro.hpp>
#include <llarp/path/path.hpp>
#include <llarp/routing/dht_message.hpp>
#include <llarp/router/abstractrouter.hpp>
#include <llarp/util/logging.hpp>

#include <random>
#include <algorithm>

namespace llarp::path
{
  static auto logcat = log::Cat("path");

  PathSet::PathSet(size_t num) : numDesiredPaths(num)
  {}

  bool
  PathSet::HandlePathDataDrop(Path_ptr, const PathID_t&, uint64_t)
  {
    return true;
  }

  runtime::Task<bool>
  PathSet::HandlePathHiddenServiceFrame(Path_ptr, const service::ProtocolFrame&)
  {
    return runtime::make_ready_task(false);
  }

  bool
  PathSet::HandlePathHiddenServiceFrameFast(Path_ptr, const service::ProtocolFrame&)
  {
    return false;
  }

  bool
  PathSet::HandlePathExitTraffic(Path_ptr, std::span<const byte_t>, uint64_t, service::ProtocolType)
  {
    return false;
  }

  bool
  PathSet::HandlePathExitUpdated(Path_ptr)
  {
    return false;
  }

  bool
  PathSet::HandlePathExitClosed(Path_ptr)
  {
    return false;
  }

  bool
  PathSet::ShouldPublishDescriptors([[maybe_unused]] llarp_time_t now) const
  {
    return false;
  }

  bool
  PathSet::HandleGotIntroMessage(std::shared_ptr<const dht::GotIntroMessage>)
  {
    return false;
  }

  bool
  PathSet::HandleGotRouterMessage(std::shared_ptr<const dht::GotRouterMessage>)
  {
    return false;
  }

  bool
  PathSet::HandleGotNameMessage(std::shared_ptr<const dht::GotNameMessage>)
  {
    return false;
  }

  routing::IMessageHandler*
  PathSet::GetDHTHandler()
  {
    return nullptr;
  }

  bool
  PathSet::PublishIntroSet(const service::EncryptedIntroSet&, AbstractRouter*)
  {
    return false;
  }

  void
  PathSet::ForEachPath(std::function<void(const Path_ptr&)> visit) const
  {
    Lock_t lock(m_PathsMutex);
    auto itr = m_Paths.begin();
    while (itr != m_Paths.end())
    {
      visit(itr->second);
      ++itr;
    }
  }

  bool
  PathSet::ShouldBuildMore(llarp_time_t now) const
  {
    (void)now;
    const auto building = NumInStatus(ePathBuilding);
    if (building >= numDesiredPaths)
      return false;
    const auto established = NumInStatus(ePathEstablished);
    return established < numDesiredPaths;
  }

  bool
  PathSet::ShouldBuildMoreForRoles(llarp_time_t now, PathRole roles) const
  {
    Lock_t l(m_PathsMutex);
    const size_t required = MinRequiredForRoles(roles);
    size_t has = 0;
    for (const auto& item : m_Paths)
    {
      if (item.second->SupportsAnyRoles(roles))
      {
        if (!item.second->ExpiresSoon(now))
          ++has;
      }
    }
    return has < required;
  }

  size_t
  PathSet::MinRequiredForRoles(PathRole roles) const
  {
    (void)roles;
    return 0;
  }

  size_t
  PathSet::NumPathsExistingAt(llarp_time_t futureTime, PathRole roles) const
  {
    size_t num = 0;
    Lock_t l(m_PathsMutex);
    for (const auto& item : m_Paths)
    {
      if (item.second->IsReady() && !item.second->Expired(futureTime)
          && item.second->SupportsAnyRoles(roles))
        ++num;
    }
    return num;
  }

  runtime::Task<void>
  PathSet::TickPaths(AbstractRouter* r)
  {
    const auto now = llarp::time_now_ms();
    std::vector<Path_ptr> paths;
    {
      Lock_t l{m_PathsMutex};
      paths.reserve(m_Paths.size());
      for (auto& item : m_Paths)
        paths.emplace_back(item.second);
    }
    for (auto& p : paths)
      co_await p->Tick(now, r);
  }

  runtime::Task<void>
  PathSet::Tick(llarp_time_t)
  {
    std::unordered_set<RouterID> endpoints;
    {
      Lock_t l(m_PathsMutex);
      for (auto& item : m_Paths)
      {
        endpoints.emplace(item.second->Endpoint());
      }
    }

    m_PathCache.clear();
    for (const auto& ep : endpoints)
    {
      if (auto path = GetPathByRouter(ep))
      {
        m_PathCache[ep] = path->weak_from_this();
      }
    }
    co_return;
  }

  runtime::Task<void>
  PathSet::ExpirePaths(llarp_time_t now, AbstractRouter* router)
  {
    std::vector<PathID_t> expired;
    {
      Lock_t l(m_PathsMutex);
      if (m_Paths.empty())
        co_return;
      auto itr = m_Paths.begin();
      while (itr != m_Paths.end())
      {
        if (itr->second->Expired(now))
        {
          expired.push_back(itr->second->TXID());
          expired.push_back(itr->second->RXID());
          itr = m_Paths.erase(itr);
        }
        else
          ++itr;
      }
    }
    for (auto& id : expired)
      co_await router->outboundMessageHandler().RemovePath(std::move(id));
  }

  Path_ptr
  PathSet::GetEstablishedPathClosestTo(
      RouterID id, std::unordered_set<RouterID> excluding, PathRole roles) const
  {
    Lock_t l{m_PathsMutex};
    Path_ptr path = nullptr;
    RouterID dist{};
    RouterID to{};
    static_assert(id.size() == to.size());
    std::ranges::copy(id, to.begin());
    dist.Fill(0xff);
    for (const auto& item : m_Paths)
    {
      if (!item.second->IsReady())
        continue;
      if (!item.second->SupportsAnyRoles(roles))
        continue;
      if (excluding.count(item.second->Endpoint()))
        continue;
      auto localDist = item.second->Endpoint() ^ to;
      if (localDist < dist)
      {
        dist = localDist;
        path = item.second;
      }
    }
    return path;
  }

  Path_ptr
  PathSet::GetNewestPathByRouter(RouterID id, PathRole roles) const
  {
    Lock_t l(m_PathsMutex);
    Path_ptr chosen = nullptr;
    auto itr = m_Paths.begin();
    while (itr != m_Paths.end())
    {
      if (itr->second->IsReady() && itr->second->SupportsAnyRoles(roles))
      {
        if (itr->second->Endpoint() == id)
        {
          if (chosen == nullptr)
            chosen = itr->second;
          else if (chosen->intro.expiresAt < itr->second->intro.expiresAt)
            chosen = itr->second;
        }
      }
      ++itr;
    }
    return chosen;
  }

  Path_ptr
  PathSet::GetPathByRouter(RouterID id, PathRole roles) const
  {
    Lock_t l(m_PathsMutex);
    Path_ptr chosen = nullptr;
    if (roles == ePathRoleAny)
    {
      if (auto itr = m_PathCache.find(id); itr != m_PathCache.end())
      {
        if (auto cached = itr->second.lock();
            cached and cached->IsReady() and cached->SupportsAnyRoles(roles))
          return cached;
      }
    }
    auto itr = m_Paths.begin();
    while (itr != m_Paths.end())
    {
      if (itr->second->IsReady() && itr->second->SupportsAnyRoles(roles))
      {
        if (itr->second->Endpoint() == id)
        {
          if (chosen == nullptr)
            chosen = itr->second;
          else if (
              chosen->intro.latency != 0s and chosen->intro.latency > itr->second->intro.latency)
            chosen = itr->second;
        }
      }
      ++itr;
    }
    return chosen;
  }

  Path_ptr
  PathSet::GetPathByRouterForKey(RouterID id, uint64_t key, PathRole roles) const
  {
    Lock_t l(m_PathsMutex);
    std::vector<Path_ptr> matches;
    for (const auto& [_, path] : m_Paths)
    {
      if (path->IsReady() and path->SupportsAnyRoles(roles) and path->Endpoint() == id)
        matches.emplace_back(path);
    }
    if (matches.empty())
      return nullptr;
    if (matches.size() == 1)
      return matches.front();
    std::ranges::sort(
        matches, [](const Path_ptr& a, const Path_ptr& b) { return a->TXID() < b->TXID(); });
    return matches[key % matches.size()];
  }

  Path_ptr
  PathSet::GetRandomPathByRouter(RouterID id, PathRole roles) const
  {
    Lock_t l(m_PathsMutex);
    std::vector<Path_ptr> chosen;
    auto itr = m_Paths.begin();
    while (itr != m_Paths.end())
    {
      if (itr->second->IsReady() && itr->second->SupportsAnyRoles(roles))
      {
        if (itr->second->Endpoint() == id)
        {
          chosen.emplace_back(itr->second);
        }
      }
      ++itr;
    }
    if (chosen.empty())
      return nullptr;
    size_t idx = 0;
    if (chosen.size() >= 2)
    {
      idx = rand() % chosen.size();
    }
    return chosen[idx];
  }

  Path_ptr
  PathSet::GetByEndpointWithID(RouterID ep, PathID_t id) const
  {
    Lock_t l(m_PathsMutex);
    auto itr = m_Paths.begin();
    while (itr != m_Paths.end())
    {
      if (itr->second->IsEndpoint(ep, id))
      {
        return itr->second;
      }
      ++itr;
    }
    return nullptr;
  }

  Path_ptr
  PathSet::GetPathByID(PathID_t id) const
  {
    Lock_t l(m_PathsMutex);
    auto itr = m_Paths.begin();
    while (itr != m_Paths.end())
    {
      if (itr->second->RXID() == id)
        return itr->second;
      ++itr;
    }
    return nullptr;
  }

  size_t
  PathSet::AvailablePaths(PathRole roles) const
  {
    Lock_t l(m_PathsMutex);
    size_t count = 0;
    auto itr = m_Paths.begin();
    while (itr != m_Paths.end())
    {
      if (itr->second->Status() == ePathEstablished && itr->second->SupportsAnyRoles(roles))
        ++count;
      ++itr;
    }
    return count;
  }

  size_t
  PathSet::NumInStatus(PathStatus st) const
  {
    Lock_t l(m_PathsMutex);
    size_t count = 0;
    auto itr = m_Paths.begin();
    while (itr != m_Paths.end())
    {
      if (itr->second->Status() == st)
        ++count;
      ++itr;
    }
    return count;
  }

  size_t
  PathSet::NumInStatus(PathStatus st, PathRole roles) const
  {
    Lock_t l(m_PathsMutex);
    size_t count = 0;
    auto itr = m_Paths.begin();
    while (itr != m_Paths.end())
    {
      if (itr->second->Status() == st and itr->second->SupportsAnyRoles(roles))
        ++count;
      ++itr;
    }
    return count;
  }

  size_t
  PathSet::NumPaths() const
  {
    Lock_t l(m_PathsMutex);
    return m_Paths.size();
  }

  void
  PathSet::AddPath(Path_ptr path)
  {
    Lock_t l(m_PathsMutex);
    const auto upstream = path->Upstream();  // RouterID
    const auto RXID = path->RXID();          // PathID
    if (not m_Paths.emplace(std::make_pair(upstream, RXID), path).second)
    {
      log::error(
          logcat,
          "{} failed to add own path, duplicate info wtf? upstream={} rxid={}",
          Name(),
          upstream,
          RXID);
    }
  }

  Path_ptr
  PathSet::GetByUpstream(RouterID remote, PathID_t rxid) const
  {
    Lock_t l(m_PathsMutex);
    auto itr = m_Paths.find({remote, rxid});
    if (itr == m_Paths.end())
      return nullptr;
    return itr->second;
  }

  std::optional<std::set<service::Introduction>>
  PathSet::GetCurrentIntroductionsWithFilter(
      std::function<bool(const service::Introduction&)> filter) const
  {
    std::set<service::Introduction> intros;
    Lock_t l{m_PathsMutex};
    auto itr = m_Paths.begin();
    while (itr != m_Paths.end())
    {
      if (itr->second->IsReady() and itr->second->SupportsAllRoles(ePathRoleIntro)
          and filter(itr->second->intro))
      {
        intros.insert(itr->second->intro);
      }
      ++itr;
    }
    if (intros.empty())
      return std::nullopt;
    return intros;
  }

  void
  PathSet::HandlePathBuildTimeout(Path_ptr p)
  {
    log::warning(logcat, "{} path build {} timed out", Name(), p->ShortName());
    m_BuildStats.timeouts++;
  }

  void
  PathSet::HandlePathBuildFailedAt(Path_ptr p, RouterID hop)
  {
    log::warning(logcat, "{} path build {} failed at {}", Name(), p->ShortName(), hop);
    m_BuildStats.fails++;
  }

  void
  PathSet::HandlePathDied(Path_ptr p)
  {
    log::warning(logcat, "{} path {} died", Name(), p->ShortName());
  }

  void
  PathSet::PathBuildStarted(Path_ptr p)
  {
    log::info(logcat, "{} path build {} started", Name(), p->ShortName());
    m_BuildStats.attempts++;
  }

  std::string
  BuildStats::ToString() const
  {
    return fmt::format(
        "{:.2f} percent success (success={} attempts={} timeouts={} fails={})",
        SuccessRatio() * 100.0,
        success,
        attempts,
        timeouts,
        fails);
  }

  double
  BuildStats::SuccessRatio() const
  {
    if (attempts)
      return double(success) / double(attempts);
    return 0.0;
  }

  bool
  PathSet::GetNewestIntro(service::Introduction& intro) const
  {
    intro.Clear();
    bool found = false;
    Lock_t l(m_PathsMutex);
    auto itr = m_Paths.begin();
    while (itr != m_Paths.end())
    {
      if (itr->second->IsReady() && itr->second->SupportsAllRoles(ePathRoleIntro)
          && itr->second->intro.expiresAt > intro.expiresAt)
      {
        intro = itr->second->intro;
        found = true;
      }
      ++itr;
    }
    return found;
  }

  Path_ptr
  PathSet::PickRandomEstablishedPath(PathRole roles) const
  {
    std::vector<Path_ptr> established;
    Lock_t l(m_PathsMutex);
    auto itr = m_Paths.begin();
    while (itr != m_Paths.end())
    {
      if (itr->second->IsReady() && itr->second->SupportsAnyRoles(roles))
        established.push_back(itr->second);
      ++itr;
    }
    auto sz = established.size();
    if (sz)
    {
      return established[randint() % sz];
    }

    return nullptr;
  }

  Path_ptr
  PathSet::PickEstablishedPath(PathRole roles) const
  {
    std::vector<Path_ptr> established;
    Lock_t l(m_PathsMutex);
    auto itr = m_Paths.begin();
    while (itr != m_Paths.end())
    {
      if (itr->second->IsReady() && itr->second->SupportsAnyRoles(roles))
        established.push_back(itr->second);
      ++itr;
    }
    Path_ptr chosen = nullptr;
    llarp_time_t minLatency = 30s;
    for (const auto& path : established)
    {
      if (path->intro.latency < minLatency and path->intro.latency != 0s)
      {
        minLatency = path->intro.latency;
        chosen = path;
      }
    }
    return chosen;
  }

}  // namespace llarp::path
