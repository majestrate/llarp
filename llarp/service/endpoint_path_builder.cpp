#include <llarp/service/endpoint_path_builder.hpp>

#include <llarp/config/config.hpp>
#include <llarp/dht/messages/gotintro.hpp>
#include <llarp/dht/messages/gotname.hpp>
#include <llarp/dht/messages/gotrouter.hpp>
#include <llarp/nodedb.hpp>
#include <llarp/profiling.hpp>
#include <llarp/router/abstractrouter.hpp>
#include <llarp/runtime/actor.hpp>
#include <llarp/service/protocol.hpp>
#include <llarp/util/logging.hpp>

#include <algorithm>
#include <unordered_set>
#include <utility>

namespace llarp::service
{
  static auto logcat = log::Cat("endpoint");

  EndpointPathBuilder::EndpointPathBuilder(
      AbstractRouter* router,
      runtime::Actor& actor,
      size_t numDesiredPaths,
      size_t numHops,
      Hooks hooks)
      : path::Builder{router, numDesiredPaths, numHops, actor}
      , m_Actor{actor}
      , m_Hooks{std::move(hooks)}
  {}

  void
  EndpointPathBuilder::Configure(const NetworkConfig& conf)
  {
    if (conf.m_Paths.has_value())
      numDesiredPaths = *conf.m_Paths;
    if (conf.m_Hops.has_value())
      numHops = *conf.m_Hops;
  }

  path::Path::UniqueEndpointSet_t
  EndpointPathBuilder::GetUniqueEndpointsForLookup() const
  {
    path::Path::UniqueEndpointSet_t paths;
    ForEachPath([&paths](const path::Path_ptr& path) {
      if (path and path->IsReady() and path->SupportsAllRoles(path::ePathRoleIntro))
        paths.insert(path);
    });
    return paths;
  }

  runtime::Task<void>
  EndpointPathBuilder::RebuildIntroPaths(size_t count)
  {
    co_await ManualRebuild(count, GetRoles());
  }

  path::PathSet_ptr
  EndpointPathBuilder::GetSelf()
  {
    return m_Hooks.getSelf();
  }

  std::weak_ptr<path::PathSet>
  EndpointPathBuilder::GetWeak()
  {
    return m_Hooks.getWeak();
  }

  std::string
  EndpointPathBuilder::Name() const
  {
    return m_Hooks.name();
  }

  bool
  EndpointPathBuilder::ShouldBundleRC() const
  {
    return m_Hooks.shouldBundleRC();
  }

  bool
  EndpointPathBuilder::ShouldBuildMore(llarp_time_t now) const
  {
    if (BuildCooldownHit(now))
      return false;
    const auto requiredPaths = std::max(numDesiredPaths, path::min_intro_paths);
    if (NumInStatus(path::ePathBuilding, path::ePathRoleIntro) >= requiredPaths)
      return false;
    return NumPathsExistingAt(
               now + (path::default_lifetime - path::intro_path_spread), path::ePathRoleIntro)
        < requiredPaths;
  }

  path::PathRole
  EndpointPathBuilder::GetRoles() const
  {
    return path::ePathRoleIntro;
  }

  bool
  EndpointPathBuilder::ShouldPublishDescriptors(llarp_time_t now) const
  {
    return m_Hooks.shouldPublishDescriptors(now);
  }

  bool
  EndpointPathBuilder::PublishIntroSet(const EncryptedIntroSet& introset, AbstractRouter* r)
  {
    return m_Hooks.publishIntroSet(introset, r);
  }

  void
  EndpointPathBuilder::BlacklistSNode(const RouterID snode)
  {
    m_Hooks.blacklistSNode(snode);
  }

  runtime::Task<std::optional<std::vector<RouterContact>>>
  EndpointPathBuilder::GetHopsForBuild()
  {
    co_return co_await m_Actor.invoke(
        [this]() -> runtime::Task<std::optional<std::vector<RouterContact>>> {
          std::unordered_set<RouterID> exclude;
          ForEachPath([&exclude](const path::Path_ptr& path) { exclude.insert(path->Endpoint()); });
          auto blacklist = m_Hooks.snodeBlacklist();
          const auto maybe = co_await m_router.nodedb()->GetRandom(
              [exclude, r = &m_router](const auto& rc) -> runtime::Task<bool> {
                if (exclude.count(rc.pubkey) != 0)
                  co_return false;
                if (co_await r->routerProfiling().IsBadForPath(rc.pubkey))
                  co_return false;
                co_return not co_await r->IsInvalidRelay(rc.pubkey);
              });

          if (maybe)
          {
            if (auto hops =
                    co_await path::Builder::GetHopsAlignedToForBuild(maybe->pubkey, blacklist))
              co_return hops;
          }
          // fallback for small number of nodes.
          co_return co_await path::Builder::GetHopsForBuild();
        });
  }

  void
  EndpointPathBuilder::PathBuildStarted(path::Path_ptr path)
  {
    path::Builder::PathBuildStarted(std::move(path));
  }

  void
  EndpointPathBuilder::HandlePathBuilt(path::Path_ptr path)
  {
    path::Builder::HandlePathBuilt(std::move(path));
  }

  void
  EndpointPathBuilder::HandlePathDied(path::Path_ptr path)
  {
    path::Builder::HandlePathDied(path);
    if (path and path->SupportsAllRoles(path::ePathRoleIntro))
      m_Hooks.onIntroPathDied();
  }

  bool
  EndpointPathBuilder::HandlePathDataDrop(path::Path_ptr p, const PathID_t& dst, uint64_t seq)
  {
    log::warning(
        logcat, "{} message {} dropped by endpoint {} via {}", Name(), seq, p->Endpoint(), dst);
    return true;
  }

  bool
  EndpointPathBuilder::HandleGotIntroMessage(std::shared_ptr<const dht::GotIntroMessage> msg)
  {
    return m_Hooks.onGotIntro(std::move(msg));
  }

  bool
  EndpointPathBuilder::HandleGotRouterMessage(std::shared_ptr<const dht::GotRouterMessage> msg)
  {
    return m_Hooks.onGotRouter(std::move(msg));
  }

  bool
  EndpointPathBuilder::HandleGotNameMessage(std::shared_ptr<const dht::GotNameMessage> msg)
  {
    return m_Hooks.onGotName(std::move(msg));
  }

  runtime::Task<bool>
  EndpointPathBuilder::HandlePathHiddenServiceFrame(path::Path_ptr p, ProtocolFrame&& frame)
  {
    return m_Hooks.onHSFrame(std::move(p), std::move(frame));
  }

  bool
  EndpointPathBuilder::HandlePathHiddenServiceFrameFast(path::Path_ptr p, ProtocolFrame&& frame)
  {
    return m_Hooks.onHSFrameFast(std::move(p), std::move(frame));
  }

  void
  EndpointPathBuilder::SendPacketToRemote(std::span<const byte_t> pkt, ProtocolType t)
  {
    m_Hooks.onSendPacketToRemote(pkt, t);
  }

}  // namespace llarp::service
