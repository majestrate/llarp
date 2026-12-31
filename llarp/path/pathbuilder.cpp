#include <llarp/util/alloc.h>
#include <llarp/path/pathbuilder.hpp>
#include <llarp/path/path_context.hpp>

#include <llarp/config/config.hpp>
#include <llarp/crypto/crypto.hpp>
#include <llarp/messages/relay_commit.hpp>
#include <llarp/serialize.hpp>
#include <llarp/nodedb.hpp>
#include <llarp/util/logging.hpp>
#include <llarp/profiling.hpp>
#include <llarp/router/abstractrouter.hpp>
#include <llarp/router/i_rc_lookup_handler.hpp>
#include <llarp/util/buffer.hpp>
#include <llarp/util/time.hpp>
#include <llarp/link/link_manager.hpp>
#include <llarp/ev/ev.hpp>

#include <functional>
#include <limits>
#include <optional>
#include <unordered_map>
#include <unordered_set>

namespace llarp
{
  namespace
  {
    auto log_path = log::Cat("path");
  }

  struct AsyncPathKeyExchangeContext : std::enable_shared_from_this<AsyncPathKeyExchangeContext>
  {
    using Path_t = path::Path_ptr;
    using PathSet_t = path::PathSet_ptr;
    PathSet_t pathset = nullptr;
    Path_t path = nullptr;
    size_t idx = 0;
    AbstractRouter* router = nullptr;
    EventLoop_ptr loop;
    LR_CommitMessage LRCM;

    bool
    GenerateNextKey()
    {
      // current hop
      auto& hop = path->hops[idx];
      auto& frame = LRCM.frames[idx];

      auto crypto = CryptoManager::instance();

      // generate key
      crypto->encryption_keygen(hop.commkey);
      Randomize(hop.nonce);
      // do key exchange
      {
        const KeyExchangeNonce n{hop.nonce.data()};
        if (!crypto->dh_client(hop.shared, hop.rc.enckey, hop.commkey, n))
        {
          log::error(log_path, "{} Failed to generate shared key for path build", pathset->Name());
          return false;
        }
      }
      // generate nonceXOR valueself->hop->pathKey
      crypto->shorthash(hop.nonceXOR, std::span<byte_t>(hop.shared));
      ++idx;

      bool isFarthestHop = idx == path->hops.size();

      LR_CommitRecord record;
      if (isFarthestHop)
      {
        hop.upstream = hop.rc.pubkey;
      }
      else
      {
        hop.upstream = path->hops[idx].rc.pubkey;
        record.nextRC = std::make_unique<RouterContact>(path->hops[idx].rc);
      }
      // build record
      record.lifetime = hop.lifetime;
      record.version = llarp::constants::proto_version;
      record.txid = hop.txID;
      record.rxid = hop.rxID;
      record.tunnelNonce = hop.nonce;
      record.nextHop = hop.upstream;
      record.commkey = seckey_topublic(hop.commkey);

      auto buf = std::span<byte_t>(frame.data(), frame.size()).subspan(EncryptedFrameOverheadSize);
      // encode record
      try
      {
        serialize::Encode(buf, record);
      }
      catch (const std::exception&)
      {
        // failed to encode?
        log::error(log_path, "{} Failed to generate Commit Record", pathset->Name());
        DumpBuffer(buf);
        return false;
      }
      // use ephemeral keypair for frame
      SecretKey framekey;
      crypto->encryption_keygen(framekey);
      if (!frame.EncryptInPlace(framekey, hop.rc.enckey))
      {
        log::error(log_path, "{} Failed to encrypt LRCR", pathset->Name());
        return false;
      }

      if (isFarthestHop)
      {
        // farthest hop
        // TODO: encrypt junk frames because our public keys are not eligator
        return false;
      }
      return true;
    }

    /// Generate all keys asynchronously and return true when all hop keys are ready on the owning
    /// actor.
    runtime::Task<bool>
    AsyncGenerateKeys(Path_t p, EventLoop_ptr l, runtime::Actor& worker)
    {
      auto self = shared_from_this();
      path = std::move(p);
      loop = std::move(l);

      for (size_t i = 0; i < path::max_len; ++i)
      {
        LRCM.frames[i].Randomize();
      }
      auto& pathActor = path->owningActor();
      const bool ok = co_await worker.invoke(pathActor, [this]() -> bool {
        while (GenerateNextKey())
          continue;
        return idx == path->hops.size();
      });
      co_return ok and pathActor.on_actor();
    }
  };

  static runtime::Task<void>
  BuildPathAsync(
      std::shared_ptr<AsyncPathKeyExchangeContext> ctx,
      path::Path_ptr path,
      EventLoop_ptr loop,
      runtime::Actor& worker)
  {
    const auto failBuild = [&ctx]() -> runtime::Task<void> {
      if (not ctx->path)
        co_return;
      auto& pathActor = ctx->path->owningActor();
      co_await pathActor.invoke(
          [&ctx]() { ctx->path->EnterState(path::ePathFailed, ctx->router->Now()); });
    };

    if (not co_await ctx->AsyncGenerateKeys(std::move(path), std::move(loop), worker))
    {
      co_await failBuild();
      co_return;
    }

    if (ctx->pathset->IsStopped())
    {
      co_await failBuild();
      co_return;
    }

    ctx->router->pathContext().AddOwnPath(ctx->pathset, ctx->path);
    ctx->pathset->PathBuildStarted(ctx->path);

    const RouterID remote = ctx->path->Upstream();
    // persist session with router until this path is done
    if (ctx->path)
      co_await ctx->router->PersistSessionUntil(remote, ctx->path->ExpireTime());
    const auto status = co_await ctx->router->SendToOrQueue(remote, ctx->LRCM);
    if (status != SendStatus::Success)
    {
      co_await failBuild();
    }
  }
}  // namespace llarp

namespace llarp::path
{
  bool
  BuildLimiter::Attempt(const RouterID& router)
  {
    return m_EdgeLimiter.Insert(router);
  }

  void
  BuildLimiter::Decay(llarp_time_t now)
  {
    m_EdgeLimiter.Decay(now);
  }

  bool
  BuildLimiter::Limited(const RouterID& router) const
  {
    return m_EdgeLimiter.Contains(router);
  }

  Builder::Builder(AbstractRouter* p_router, size_t pathNum, size_t hops, runtime::Actor& actor)
      : path::PathSet{pathNum}, m_BuilderActor{actor}, m_router{p_router}, numHops{hops}, _run{true}
  {
    CryptoManager::instance()->encryption_keygen(enckey);
  }

  void
  Builder::ResetInternalState()
  {
    buildIntervalLimit = PATH_BUILD_RATE;
    lastBuild = 0s;
  }

  runtime::Actor&
  Builder::BuilderActor() const noexcept
  {
    return m_BuilderActor;
  }

  runtime::Task<void>
  Builder::Tick(llarp_time_t now)
  {
    auto& actor = BuilderActor();
    co_await PathSet::Tick(now);
    co_await actor.invoke([this, &now]() {
      now = llarp::time_now_ms();
      m_router->pathBuildLimiter().Decay(now);
    });
    if (not actor.on_actor())
      co_return;

    co_await ExpirePaths(now, m_router);
    const bool buildMore =
        co_await actor.invoke([this, now]() -> bool { return ShouldBuildMore(now); });
    if (not actor.on_actor())
      co_return;
    if (buildMore)
    {
      co_await actor.invoke([this]() -> runtime::Task<void> { co_await BuildOne(GetRoles()); });
      if (not actor.on_actor())
        co_return;
    }
    co_await TickPaths(m_router);
    co_await actor.invoke([this, now]() {
      if (m_BuildStats.attempts > 50)
      {
        if (m_BuildStats.SuccessRatio() <= BuildStats::MinGoodRatio && now - m_LastWarn > 5s)
        {
          log::warning(log_path, "{} has a low path build success. {}", Name(), m_BuildStats);
          m_LastWarn = now;
        }
      }
    });
  }

  runtime::Task<std::optional<RouterContact>>
  Builder::SelectFirstHop(std::set<RouterID> exclude, bool& coolingDown) const
  {
    coolingDown = false;
    auto& actor = BuilderActor();
    auto guardUseCount = co_await actor.invoke([this]() {
      // Spread active/building paths across available first-hop guard relays so multiple
      // inbound or outbound paths do not unnecessarily contend on the same guard IWP link.
      std::unordered_map<RouterID, size_t> counts;
      ForEachPath([&counts](const Path_ptr& p) {
        if (not p)
          return;
        const auto st = p->Status();
        if (st == ePathEstablished or st == ePathBuilding)
          ++counts[p->Upstream()];
      });
      return counts;
    });
    if (not actor.on_actor())
      co_return std::nullopt;

    auto peers = co_await m_router->GetPeers(true);
    std::vector<RouterContact> candidates;
#ifndef TESTNET
    co_await actor.invoke([this, &peers, &exclude, &candidates]() {
#else
    co_await actor.invoke([&peers, &exclude, &candidates]() {
#endif
      for (const auto& peer : peers)
      {
        if (not peer.established or not peer.isOutbound)
          continue;
        const RouterContact& rc = peer.rc;
#ifndef TESTNET
        if (m_router->IsBootstrapNode(rc.pubkey))
          continue;
#endif
        if (exclude.count(rc.pubkey))
          continue;
        candidates.push_back(rc);
      }
    });
    if (not actor.on_actor())
      co_return std::nullopt;

    std::optional<RouterContact> bestRC;
    size_t bestUseCount = std::numeric_limits<size_t>::max();

    for (const auto& rc : candidates)
    {
      if (co_await m_router->routerProfiling().IsBadForPath(rc.pubkey))
      {
        if (not actor.running())
          co_return std::nullopt;
        continue;
      }
      if (co_await m_router->IsInvalidRelay(rc.pubkey))
      {
        if (not actor.running())
          co_return std::nullopt;
        continue;
      }

      bool pickNow = false;
      co_await actor.invoke(
          [this, &rc, &coolingDown, &guardUseCount, &bestRC, &bestUseCount, &pickNow]() {
            // Clients keep few edges by default, so the per-edge limiter can cover
            // every usable first hop until the limiter decays.
            if (BuildCooldownHit(rc.pubkey))
            {
              coolingDown = true;
              return;
            }

            const auto itr = guardUseCount.find(rc.pubkey);
            const size_t useCount = itr != guardUseCount.end() ? itr->second : 0;
            if (useCount == 0)
              pickNow = true;
            else if (useCount < bestUseCount)
            {
              bestUseCount = useCount;
              bestRC = rc;
            }
          });
      if (not actor.on_actor())
        co_return std::nullopt;
      if (pickNow)
        co_return rc;
    }
    co_return bestRC;
  }

  runtime::Task<std::optional<std::vector<RouterContact>>>
  Builder::GetHopsForBuild()
  {
    auto& actor = BuilderActor();
    auto usedEndpoints = co_await actor.invoke([this]() {
      std::unordered_set<RouterID> used;
      ForEachPath([&used](const Path_ptr& p) {
        if (not p)
          return;
        const auto st = p->Status();
        if (st == ePathEstablished or st == ePathBuilding)
          used.insert(p->Endpoint());
      });
      return used;
    });
    if (not actor.on_actor())
      co_return std::nullopt;

    auto uniqueFilter = [r = m_router,
                         used = std::move(usedEndpoints)](const auto& rc) -> runtime::Task<bool> {
      if (used.contains(rc.pubkey))
        co_return false;
      if (co_await r->routerProfiling().IsBadForPath(rc.pubkey))
        co_return false;
      co_return not co_await r->IsInvalidRelay(rc.pubkey);
    };
    const auto firstMaybe = co_await m_router->nodedb()->GetRandom(uniqueFilter);
    if (firstMaybe)
    {
      co_return co_await actor.invoke(
          [this,
           pk = firstMaybe->pubkey]() -> runtime::Task<std::optional<std::vector<RouterContact>>> {
            co_return co_await GetHopsAlignedToForBuild(pk);
          });
    }
    if (not actor.running())
      co_return std::nullopt;

    auto fallbackFilter = [r = m_router](const auto& rc) -> runtime::Task<bool> {
      if (co_await r->routerProfiling().IsBadForPath(rc.pubkey))
        co_return false;
      co_return not co_await r->IsInvalidRelay(rc.pubkey);
    };
    const auto fallbackMaybe = co_await m_router->nodedb()->GetRandom(fallbackFilter);
    co_return co_await actor.invoke(
        [this, fallbackMaybe]() -> runtime::Task<std::optional<std::vector<RouterContact>>> {
          if (not fallbackMaybe)
            co_return std::nullopt;
          co_return co_await GetHopsAlignedToForBuild(fallbackMaybe->pubkey);
        });
  }

  bool
  Builder::Stop()
  {
    _run = false;
    // tell all our paths that they are to be ignored
    const auto now = Now();
    Lock_t l(m_PathsMutex);
    for (auto& item : m_Paths)
    {
      item.second->EnterState(ePathIgnore, now);
    }
    return true;
  }

  bool
  Builder::IsStopped() const
  {
    return !_run.load();
  }

  bool
  Builder::ShouldRemove() const
  {
    return IsStopped() and NumInStatus(ePathEstablished) == 0;
  }

  const SecretKey&
  Builder::GetTunnelEncryptionSecretKey() const
  {
    return enckey;
  }

  bool
  Builder::BuildCooldownHit(RouterID edge) const
  {
    return m_router->pathBuildLimiter().Limited(edge);
  }

  bool
  Builder::BuildCooldownHit(llarp_time_t now) const
  {
    return now < lastBuild + buildIntervalLimit;
  }

  bool
  Builder::ShouldBuildMore(llarp_time_t now) const
  {
    if (IsStopped())
      return false;
    if (BuildCooldownHit(now))
      return false;
    return PathSet::ShouldBuildMore(now);
  }

  runtime::Task<void>
  Builder::BuildOne(PathRole roles)
  {
    auto self = GetSelf();
    auto& actor = BuilderActor();
    const auto maybe = co_await GetHopsForBuild();
    co_await actor.invoke([this, &maybe, roles]() {
      if (maybe)
        Build(*maybe, roles);
      else
        log::warning(log_path, "{} did not build path, no hops available.", Name());
    });
  }

  bool
  Builder::UrgentBuild(llarp_time_t) const
  {
    return buildIntervalLimit > MIN_PATH_BUILD_INTERVAL * 4;
  }

  runtime::Task<std::optional<std::vector<RouterContact>>>
  Builder::GetHopsAlignedToForBuild(RouterID endpoint, std::set<RouterID> exclude)
  {
    const auto pathConfig = m_router->GetConfig()->paths;

    std::vector<RouterContact> hops;
    {
      bool coolingDown = false;
      std::set<RouterID> firstHopExclude = exclude;
      if (numHops > 1)
        firstHopExclude.insert(endpoint);
      const auto maybe = co_await SelectFirstHop(std::move(firstHopExclude), coolingDown);
      if (not maybe.has_value())
      {
        if (coolingDown)
          log::debug(log_path, "{} first hop edges are cooling down", Name());
        else
          log::warning(log_path, "{} has no first hop candidate", Name());
        co_return std::nullopt;
      }
      hops.emplace_back(*maybe);
    };

    RouterContact endpointRC;
    if (const auto maybe = co_await m_router->nodedb()->Get(endpoint))
    {
      endpointRC = *maybe;
    }
    else
      co_return std::nullopt;

    auto& actor = BuilderActor();
    if (co_await m_router->IsInvalidRelay(endpointRC.pubkey))
      co_return std::nullopt;
    const size_t targetHops = co_await actor.invoke([this]() { return numHops; });
    if (not actor.on_actor())
      co_return std::nullopt;

    for (size_t idx = hops.size(); idx < targetHops; ++idx)
    {
      if (idx + 1 == targetHops)
      {
        if (co_await m_router->routerProfiling().IsBadForPathAfter(
                hops.back().pubkey, endpointRC.pubkey))
          co_return std::nullopt;
        co_await actor.invoke([&hops, &endpointRC]() { hops.emplace_back(endpointRC); });
        if (not actor.on_actor())
          co_return std::nullopt;
      }
      else
      {
        auto filter = [&hops, r = m_router, endpointRC, pathConfig, exclude](
                          const auto& rc) -> runtime::Task<bool> {
          if (exclude.count(rc.pubkey))
            co_return false;

          std::set<RouterContact> hopsSet;
          hopsSet.insert(endpointRC);
          hopsSet.insert(hops.begin(), hops.end());

          if (co_await r->routerProfiling().IsBadForPathAfter(hops.back().pubkey, rc.pubkey))
            co_return false;
          if (co_await r->IsInvalidRelay(rc.pubkey))
            co_return false;
          for (const auto& hop : hopsSet)
          {
            if (hop.pubkey == rc.pubkey)
              co_return false;
          }

          hopsSet.insert(rc);
#ifndef TESTNET
          if (not pathConfig.Acceptable(hopsSet))
            co_return false;
#endif
          co_return rc.pubkey != endpointRC.pubkey;
        };

        if (const auto maybe = co_await m_router->nodedb()->GetRandom(filter))
          hops.emplace_back(*maybe);
        else
          co_return std::nullopt;
      }
    }
    co_return hops;
  }

  runtime::Task<void>
  Builder::BuildOneAlignedTo(RouterID remote)
  {
    auto self = GetSelf();
    auto& actor = BuilderActor();
    const auto maybe = co_await GetHopsAlignedToForBuild(remote);
    co_await actor.invoke([this, &maybe, remote]() {
      if (maybe.has_value())
      {
        log::info(log_path, "{} building path to {}", Name(), remote);
        Build(*maybe, GetRoles());
      }
    });
  }

  runtime::Task<Path_ptr>
  Builder::BuildAndWaitAlignedTo(RouterID endpoint, PathRole roles, llarp_time_t lifetime)
  {
    auto self = GetSelf();
    auto& actor = BuilderActor();
    const auto maybe = co_await actor.invoke(
        [this, endpoint]() -> runtime::Task<std::optional<std::vector<RouterContact>>> {
          co_return co_await GetHopsAlignedToForBuild(endpoint);
        });
    if (not maybe)
      co_return nullptr;

    co_return co_await actor.invoke(
        [this, &maybe, endpoint, roles, lifetime, &actor]() -> runtime::Task<Path_ptr> {
          log::info(
              log_path,
              "{} building path to {} with lifetime {}",
              Name(),
              endpoint,
              ToString(lifetime));
          auto path = StartBuild(*maybe, roles, lifetime);
          if (not path)
            co_return nullptr;

          const auto deadline = Now() + build_timeout + 5s;
          while (path->Status() == ePathBuilding)
          {
            if (Now() >= deadline)
              co_return nullptr;
            co_await m_router->loop()->sleep(100ms, actor);
            if (not actor.on_actor())
              co_return nullptr;
          }
          if (path->IsReady() and path->Endpoint() == endpoint)
            co_return path;
          co_return nullptr;
        });
  }

  llarp_time_t
  Builder::Now() const
  {
    return m_router->Now();
  }

  void
  Builder::Build(std::vector<RouterContact> hops, PathRole roles)
  {
    StartBuild(std::move(hops), roles, default_lifetime);
  }

  Path_ptr
  Builder::StartBuild(std::vector<RouterContact> hops, PathRole roles, llarp_time_t lifetime)
  {
    if (IsStopped())
      return nullptr;
    const RouterID edge{hops[0].pubkey};
    if (not m_router->pathBuildLimiter().Attempt(edge))
    {
      log::warning(log_path, "{} building too fast to edge router {}", Name(), edge);
      return nullptr;
    }
    lastBuild = Now();
    // async generate keys
    auto ctx = std::make_shared<AsyncPathKeyExchangeContext>();
    ctx->router = m_router;
    auto self = GetSelf();
    ctx->pathset = self;
    std::string path_shortName = "[path " + m_router->ShortName() + "-";
    path_shortName = path_shortName + std::to_string(m_router->NextPathBuildNumber()) + "]";
    auto& actor = BuilderActor();
    auto& worker = m_router->workerActor();
    auto path =
        std::make_shared<path::Path>(hops, GetWeak(), roles, std::move(path_shortName), actor);
    for (auto& hop : path->hops)
      hop.lifetime = lifetime;
    log::info(log_path, "{} build {}: {}", Name(), path->ShortName(), path->HopsString());

    actor.dispatch([ctx = std::move(ctx), path, loop = m_router->loop(), &worker]() mutable {
      return BuildPathAsync(std::move(ctx), std::move(path), std::move(loop), worker);
    });
    return path;
  }

  void
  Builder::HandlePathBuilt(Path_ptr p)
  {
    // Probe paths used to fetch hop stats must not rehabilitate hops under investigation
    // or clear intro-path build backoff.
    if (not p->SupportsAllRoles(ePathRoleDHT))
    {
      buildIntervalLimit = PATH_BUILD_RATE;
      auto& profilingActor = m_router->routerProfiling().Actor();
      profilingActor.dispatch([profiling = &m_router->routerProfiling(), p]() {
        return profiling->MarkPathSuccess(*p);
      });
    }

    log::info(log_path, "{} built latency={}", p->Name(), ToString(p->intro.latency));
    m_BuildStats.success++;
  }

  void
  Builder::HandlePathBuildFailedAt(Path_ptr p, RouterID edge)
  {
    PathSet::HandlePathBuildFailedAt(p, edge);
    if (not p->SupportsAllRoles(ePathRoleDHT))
      DoPathBuildBackoff();
  }

  void
  Builder::DoPathBuildBackoff()
  {
    static constexpr std::chrono::milliseconds MaxBuildInterval = 30s;
    // linear backoff
    buildIntervalLimit = std::min(PATH_BUILD_RATE + buildIntervalLimit, MaxBuildInterval);
    log::warning(log_path, "{} build interval is now {}", Name(), ToString(buildIntervalLimit));
  }

  runtime::Task<void>
  Builder::RefreshTimedOutRouter(RouterID router)
  {
    auto self = GetSelf();
    if (not router.IsValidIdentity())
      co_return;
    auto& logicActor = m_router->logicActor();
    log::info(log_path, "looking up {} because of path build timeout", router);
    auto outcome = co_await m_router->rcLookupHandler().GetRC(router, true);
    if (outcome.result == RCRequestResult::Success && outcome.rc)
    {
      co_await logicActor.invoke([this, &outcome, router]() -> runtime::Task<void> {
        log::info(log_path, "refreshed rc for {}", router);
        co_await m_router->nodedb()->PutIfNewer(*outcome.rc);
      });
      if (not logicActor.on_actor())
        co_return;
    }

    const bool skip = co_await logicActor.invoke([this, router]() -> bool {
      // Relays keep the nodedb from the service node list. Clients drop a hop
      // only after path builds fail over an elevated number of relays.
      return m_router->IsServiceNode() or m_router->IsBootstrapNode(router);
    });
    if (skip or not logicActor.on_actor())
      co_return;

    const bool unusable = outcome.result == RCRequestResult::InvalidRouter
        or outcome.result == RCRequestResult::BadRC;
    if (not unusable)
    {
      if (not co_await m_router->routerProfiling().ShouldPurge(router))
        co_return;
      // Profiling can mark a hop unusable, but clients still drop the RC only
      // after path builds fail over an elevated number of distinct relays.
      const bool invalid = co_await logicActor.invoke([this, router]() -> runtime::Task<bool> {
        co_return co_await m_router->IsInvalidRelay(router);
      });
      if (not invalid or not logicActor.on_actor())
        co_return;
    }

    co_await logicActor.invoke([this, router]() -> runtime::Task<void> {
      log::warning(log_path, "removing router {} because of path build timeout", router);
      co_await m_router->nodedb()->Remove(router);
    });
  }

  void
  Builder::HandlePathBuildTimeout(Path_ptr p)
  {
    PathSet::HandlePathBuildTimeout(p);
    if (not p->SupportsAllRoles(ePathRoleDHT))
      DoPathBuildBackoff();
    std::vector<RouterID> hopIDs;
    hopIDs.reserve(p->hops.size());
    for (const auto& hop : p->hops)
      hopIDs.emplace_back(hop.rc.pubkey);

    auto& logicActor = m_router->logicActor();
    logicActor.dispatch(
        [self = GetSelf(), this, &logicActor, p, hopIDs = std::move(hopIDs)]()
            -> runtime::Task<void> {
          // A confirmed build that never finished latency is not a hop timeout.
          if (not p->GotConfirm())
          {
            // Probe paths must not mark investigated hops timed out.
            if (not p->SupportsAllRoles(ePathRoleDHT))
              co_await m_router->routerProfiling().MarkPathTimeout(*p);
            co_await logicActor.invoke([this, &logicActor, p, &hopIDs]() -> runtime::Task<void> {
              co_await m_router->RecordPathBuildFailure(hopIDs, std::nullopt);
              // Probe paths exist to fetch hop stats; a timed-out probe must not spawn more
              // queries.
              if (not p->SupportsAllRoles(ePathRoleDHT))
              {
                for (size_t idx = 0; idx < hopIDs.size(); ++idx)
                {
                  const auto router = hopIDs[idx];
                  std::optional<RouterID> peer;
                  if (idx + 1 < hopIDs.size())
                    peer = hopIDs[idx + 1];
                  else if (idx > 0)
                    peer = hopIDs[idx - 1];
                  logicActor.dispatch(
                      [router, peer, r = m_router] { return r->QueryHopStats(router, peer); });
                }
              }
            });
            if (not logicActor.on_actor())
              co_return;
          }
          co_await logicActor.invoke([this, &self, &logicActor, &hopIDs]() {
            for (const auto& router : hopIDs)
            {
              // look up router and see if it's still on the network
              logicActor.dispatch([self, this, router] { return RefreshTimedOutRouter(router); });
            }
          });
        });
  }

  runtime::Task<void>
  Builder::ManualRebuild(size_t num, PathRole roles)
  {
    log::debug(log_path, "{} manual rebuild {}", Name(), num);
    while (num--)
      co_await BuildOne(roles);
  }

  PathRole
  Builder::GetRoles() const
  {
    return ePathRoleAny;
  }

  BuildStats
  Builder::CurrentBuildStats() const
  {
    return m_BuildStats;
  }

}  // namespace llarp::path
