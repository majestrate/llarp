#include <llarp/util/alloc.h>
#include <llarp/path/path_context.hpp>

#include <llarp/messages/relay_commit.hpp>
#include <llarp/net/sock_addr.hpp>
#include <llarp/path/path.hpp>
#include <llarp/router/abstractrouter.hpp>
#include <llarp/router/i_outbound_message_handler.hpp>
#include <llarp/util/logging.hpp>
#include <algorithm>

namespace llarp::path
{
  static auto logcat = log::Cat("path");

  static constexpr auto DefaultPathBuildLimit = 500ms;

  PathContext::PathContext(AbstractRouter* router)
      : m_Router(router), m_PathLimits(DefaultPathBuildLimit)
  {}

  void
  PathContext::AllowTransit()
  {
    m_AllowTransit = true;
  }

  bool
  PathContext::AllowingTransit() const
  {
    return m_AllowTransit;
  }

  bool
  PathContext::CheckPathLimitHitByAddr(const SockAddr& addr)
  {
#ifdef TESTNET
    return false;
#else
    // try inserting remote address by ip into decaying hash set
    // if it cannot insert it has hit a limit
    return not m_PathLimits.Insert(addr.getIP());
#endif
  }

  const EventLoop_ptr&
  PathContext::loop()
  {
    return m_Router->loop();
  }

  const SecretKey&
  PathContext::EncryptionSecretKey()
  {
    return m_Router->encryption();
  }

  bool
  PathContext::HopIsUs(const RouterID& k) const
  {
    return std::ranges::equal(std::span{m_Router->pubkey(), PUBKEYSIZE}, k);
  }

  PathContext::EndpointPathPtrSet
  PathContext::FindOwnedPathsWithEndpoint(const RouterID& r)
  {
    EndpointPathPtrSet found;
    if (m_OurPathsCount.load(std::memory_order_acquire) == 0)
      return found;
    m_OurPaths.ForEach([&](const Path_ptr& p) {
      if (p->Endpoint() == r && p->IsReady())
        found.insert(p);
    });
    return found;
  }

  runtime::Task<SendStatus>
  PathContext::ForwardLRCM(const RouterID& nextHop, const std::array<EncryptedFrame, 8>& frames)
  {
    const LR_CommitMessage msg{frames};

    log::debug(logcat, "forwarding LRCM to {}", nextHop);

    return m_Router->SendToOrQueue(nextHop, msg);
  }

  template <
      typename Lock_t,
      typename Map_t,
      typename Key_t,
      typename CheckValue_t,
      typename GetFunc_t,
      typename Return_ptr = HopHandler_ptr>
  Return_ptr
  MapGet(Map_t& map, const Key_t& k, CheckValue_t check, GetFunc_t get)
  {
    Lock_t lock(map.first);
    auto range = map.second.equal_range(k);
    for (auto i = range.first; i != range.second; ++i)
    {
      if (check(i->second))
        return get(i->second);
    }
    return nullptr;
  }

  template <typename Lock_t, typename Map_t, typename Key_t, typename CheckValue_t>
  bool
  MapHas(Map_t& map, const Key_t& k, CheckValue_t check)
  {
    Lock_t lock(map.first);
    auto range = map.second.equal_range(k);
    for (auto i = range.first; i != range.second; ++i)
    {
      if (check(i->second))
        return true;
    }
    return false;
  }

  template <typename Lock_t, typename Map_t, typename Key_t, typename Value_t>
  void
  MapPut(Map_t& map, const Key_t& k, const Value_t& v)
  {
    Lock_t lock(map.first);
    map.second.emplace(k, v);
  }

  template <typename Lock_t, typename Map_t, typename Visit_t>
  void
  MapIter(Map_t& map, Visit_t v)
  {
    Lock_t lock(map.first);
    for (const auto& item : map.second)
      v(item);
  }

  template <typename Lock_t, typename Map_t, typename Key_t, typename Check_t>
  void
  MapDel(Map_t& map, const Key_t& k, Check_t check)
  {
    Lock_t lock(map.first);
    auto range = map.second.equal_range(k);
    for (auto i = range.first; i != range.second;)
    {
      if (check(i->second))
        i = map.second.erase(i);
      else
        ++i;
    }
  }

  void
  PathContext::AddOwnPath(PathSet_ptr set, Path_ptr path)
  {
    set->AddPath(path);
    util::Lock lock(m_OurPaths.first);
    m_OurPaths.second.emplace(path->TXID(), path);
    m_OurPaths.second.emplace(path->RXID(), path);
    m_OurPathsCount.store(m_OurPaths.second.size(), std::memory_order_release);
  }

  bool
  PathContext::HasTransitHop(const TransitHopInfo& info)
  {
    return MapHas<SyncTransitMap_t::Lock_t>(
        m_TransitPaths, info.txID, [info](const std::shared_ptr<TransitHop>& hop) -> bool {
          return info == hop->info;
        });
  }

  std::optional<std::weak_ptr<TransitHop>>
  PathContext::TransitHopByInfo(const TransitHopInfo& info)
  {
    // this is ugly as sin
    auto own = MapGet<
        SyncTransitMap_t::Lock_t,
        decltype(m_TransitPaths),
        PathID_t,
        std::function<bool(const std::shared_ptr<TransitHop>&)>,
        std::function<TransitHop*(const std::shared_ptr<TransitHop>&)>,
        TransitHop*>(
        m_TransitPaths,
        info.txID,
        [info](const auto& hop) -> bool { return hop->info == info; },
        [](const auto& hop) -> TransitHop* { return hop.get(); });
    if (own)
      return own->weak_from_this();
    return std::nullopt;
  }

  std::optional<std::weak_ptr<TransitHop>>
  PathContext::TransitHopByUpstream(const RouterID& upstream, const PathID_t& id)
  {
    // this is ugly as sin as well
    auto own = MapGet<
        SyncTransitMap_t::Lock_t,
        decltype(m_TransitPaths),
        PathID_t,
        std::function<bool(const std::shared_ptr<TransitHop>&)>,
        std::function<TransitHop*(const std::shared_ptr<TransitHop>&)>,
        TransitHop*>(
        m_TransitPaths,
        id,
        [upstream](const auto& hop) -> bool { return hop->info.upstream == upstream; },
        [](const auto& hop) -> TransitHop* { return hop.get(); });
    if (own)
      return own->weak_from_this();
    return std::nullopt;
  }

  HopHandler_ptr
  PathContext::GetByUpstream(const RouterID& remote, const PathID_t& id)
  {
    if (m_OurPathsCount.load(std::memory_order_acquire) != 0)
    {
      auto own = MapGet<util::Lock>(
          m_OurPaths,
          id,
          [remote](const Path_ptr& path) -> bool {
            return path and not path->hops.empty() and path->Upstream() == remote;
          },
          [](Path_ptr p) -> HopHandler_ptr { return p; });
      if (own)
        return own;
    }

    return MapGet<SyncTransitMap_t::Lock_t>(
        m_TransitPaths,
        id,
        [remote](const std::shared_ptr<TransitHop>& hop) -> bool {
          return hop->info.upstream == remote;
        },
        [](const std::shared_ptr<TransitHop>& h) -> HopHandler_ptr { return h; });
  }

  bool
  PathContext::TransitHopPreviousIsRouter(const PathID_t& path, const RouterID& otherRouter)
  {
    SyncTransitMap_t::Lock_t lock(m_TransitPaths.first);
    auto itr = m_TransitPaths.second.find(path);
    if (itr == m_TransitPaths.second.end())
      return false;
    return itr->second->info.downstream == otherRouter;
  }

  HopHandler_ptr
  PathContext::GetByDownstream(const RouterID& remote, const PathID_t& id)
  {
    return MapGet<SyncTransitMap_t::Lock_t>(
        m_TransitPaths,
        id,
        [remote](const std::shared_ptr<TransitHop>& hop) -> bool {
          return hop->info.downstream == remote;
        },
        [](const std::shared_ptr<TransitHop>& h) -> HopHandler_ptr { return h; });
  }

  PathSet_ptr
  PathContext::GetLocalPathSet(const PathID_t& id)
  {
    if (m_OurPathsCount.load(std::memory_order_acquire) == 0)
      return nullptr;
    auto& map = m_OurPaths;
    util::Lock lock(map.first);
    auto itr = map.second.find(id);
    if (itr != map.second.end())
    {
      if (auto parent = itr->second->m_PathSet.lock())
        return parent;
    }
    return nullptr;
  }

  const byte_t*
  PathContext::OurRouterID() const
  {
    return m_Router->pubkey();
  }

  AbstractRouter*
  PathContext::Router()
  {
    return m_Router;
  }

  TransitHop_ptr
  PathContext::GetPathForTransfer(const PathID_t& id)
  {
    const RouterID us(OurRouterID());
    auto& map = m_TransitPaths;
    {
      SyncTransitMap_t::Lock_t lock(map.first);
      auto range = map.second.equal_range(id);
      for (auto i = range.first; i != range.second; ++i)
      {
        if (i->second->info.upstream == us)
          return i->second;
      }
    }
    return nullptr;
  }

  uint64_t
  PathContext::CurrentTransitPaths()
  {
    SyncTransitMap_t::Lock_t lock(m_TransitPaths.first);
    const auto& map = m_TransitPaths.second;
    return map.size() / 2;
  }

  uint64_t
  PathContext::CurrentOwnedPaths(path::PathStatus st)
  {
    if (m_OurPathsCount.load(std::memory_order_acquire) == 0)
      return 0;
    uint64_t num{};
    util::Lock lock{m_OurPaths.first};
    auto& map = m_OurPaths.second;
    for (auto itr = map.begin(); itr != map.end(); ++itr)
    {
      if (itr->second->Status() == st)
        num++;
    }
    return num / 2;
  }

  void
  PathContext::PutTransitHop(std::shared_ptr<TransitHop> hop)
  {
    MapPut<SyncTransitMap_t::Lock_t>(m_TransitPaths, hop->info.txID, hop);
    MapPut<SyncTransitMap_t::Lock_t>(m_TransitPaths, hop->info.rxID, hop);
  }

  runtime::Task<void>
  PathContext::ExpirePaths(llarp_time_t now)
  {
    // decay limits
    m_PathLimits.Decay(now);

    std::vector<PathID_t> expiredTransitIDs;
    std::vector<HopHandler_ptr> hopsToDecay;
    std::unordered_set<const IHopHandler*> seen;

    {
      SyncTransitMap_t::Lock_t lock(m_TransitPaths.first);
      auto& map = m_TransitPaths.second;
      auto itr = map.begin();
      while (itr != map.end())
      {
        if (itr->second->Expired(now))
        {
          expiredTransitIDs.push_back(itr->first);
          itr = map.erase(itr);
        }
        else
        {
          if (seen.insert(itr->second.get()).second)
            hopsToDecay.push_back(itr->second);
          ++itr;
        }
      }
    }
    if (m_OurPathsCount.load(std::memory_order_acquire) != 0)
    {
      util::Lock lock(m_OurPaths.first);
      auto& map = m_OurPaths.second;
      auto itr = map.begin();
      while (itr != map.end())
      {
        if (itr->second->Expired(now))
        {
          itr = map.erase(itr);
        }
        else
        {
          if (seen.insert(itr->second.get()).second)
            hopsToDecay.push_back(itr->second);
          ++itr;
        }
      }
      m_OurPathsCount.store(map.size(), std::memory_order_release);
    }

    for (const auto& pathid : expiredTransitIDs)
      co_await m_Router->outboundMessageHandler().RemovePath(pathid);

    for (auto& hop : hopsToDecay)
      hop->DecayDownstreamFilter(now);

    for (auto& hop : hopsToDecay)
    {
      auto& hopActor = hop->owningActor();
      co_await hopActor.invoke([&hop, now]() { hop->DecayFilters(now); });
    }

    auto& logicActor = m_Router->logicActor();
    try
    {
      if (not co_await logicActor.invoke([] { return true; }))
        co_return;
    }
    catch (const runtime::ActorNotRunning&)
    {
      co_return;
    }
  }

  routing::MessageHandler_ptr
  PathContext::GetHandler(const PathID_t& id)
  {
    routing::MessageHandler_ptr h = nullptr;
    auto pathset = GetLocalPathSet(id);
    if (pathset)
    {
      h = pathset->GetPathByID(id);
    }
    if (h)
      return h;
    const RouterID us(OurRouterID());
    auto& map = m_TransitPaths;
    {
      SyncTransitMap_t::Lock_t lock(map.first);
      auto range = map.second.equal_range(id);
      for (auto i = range.first; i != range.second; ++i)
      {
        if (i->second->info.upstream == us)
          return i->second;
      }
    }
    return nullptr;
  }

  void
  PathContext::RemovePathSet(PathSet_ptr)
  {}

}  // namespace llarp::path
