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
#include <llarp/link/link_manager.hpp>

#include <functional>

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
      record.lifetime = path::default_lifetime;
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
      if (not co_await worker.schedule())
        co_return false;
      while (GenerateNextKey())
        continue;
      if (not co_await path->owningActor().schedule())
        co_return false;
      co_return idx == path->hops.size();
    }
  };

  static runtime::Task<void>
  BuildPathAsync(
      std::shared_ptr<AsyncPathKeyExchangeContext> ctx,
      path::Path_ptr path,
      EventLoop_ptr loop,
      runtime::Actor& worker)
  {
    if (not co_await ctx->AsyncGenerateKeys(std::move(path), std::move(loop), worker))
      co_return;

    if (ctx->pathset->IsStopped())
      co_return;

    if (not ctx->router->pathContext().AddOwnPath(ctx->pathset, ctx->path))
    {
      if (not co_await ctx->path->owningActor().schedule())
        co_return;
      ctx->path->EnterState(path::ePathFailed, ctx->router->Now());
      co_return;
    }
    ctx->pathset->PathBuildStarted(ctx->path);

    const RouterID remote = ctx->path->Upstream();
    // persist session with router until this path is done
    if (ctx->path)
      co_await ctx->router->PersistSessionUntil(remote, ctx->path->ExpireTime());
    const auto status = co_await ctx->router->SendToOrQueue(remote, ctx->LRCM);
    if (status != SendStatus::Success)
    {
      if (not co_await ctx->path->owningActor().schedule())
        co_return;
      ctx->path->EnterState(path::ePathFailed, ctx->router->Now());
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
    co_await PathSet::Tick(now);
    if (not co_await BuilderActor().schedule())
      co_return;
    now = llarp::time_now_ms();
    m_router->pathBuildLimiter().Decay(now);

    co_await ExpirePaths(now, m_router);
    if (not co_await BuilderActor().schedule())
      co_return;
    if (ShouldBuildMore(now))
    {
      co_await BuildOne();
      if (not co_await BuilderActor().schedule())
        co_return;
    }
    co_await TickPaths(m_router);
    if (not co_await BuilderActor().schedule())
      co_return;
    if (m_BuildStats.attempts > 50)
    {
      if (m_BuildStats.SuccessRatio() <= BuildStats::MinGoodRatio && now - m_LastWarn > 5s)
      {
        log::warning(log_path, "{} has a low path build success. {}", Name(), m_BuildStats);
        m_LastWarn = now;
      }
    }
  }

  runtime::Task<std::optional<RouterContact>>
  Builder::SelectFirstHop(std::set<RouterID> exclude, bool& coolingDown) const
  {
    coolingDown = false;

    auto peers = co_await m_router->GetPeers(true);
    if (not co_await BuilderActor().schedule())
      co_return std::nullopt;

    for (const auto& peer : peers)
    {
      if (peer.established && peer.isOutbound)
      {
        const RouterContact& rc = peer.rc;
#ifndef TESTNET
        if (m_router->IsBootstrapNode(rc.pubkey))
          continue;
#endif
        if (exclude.count(rc.pubkey))
          continue;

        if (co_await m_router->routerProfiling().IsBadForPath(rc.pubkey))
        {
          if (not co_await BuilderActor().schedule())
            co_return std::nullopt;
          continue;
        }

        if (co_await m_router->IsInvalidRelay(rc.pubkey))
        {
          if (not co_await BuilderActor().schedule())
            co_return std::nullopt;
          continue;
        }
        if (not co_await BuilderActor().schedule())
          co_return std::nullopt;

        // Clients keep few edges by default, so the per-edge limiter can cover
        // every usable first hop until the limiter decays.
        if (BuildCooldownHit(rc.pubkey))
        {
          coolingDown = true;
          continue;
        }

        co_return rc;
      }
    }
    co_return std::nullopt;
  }

  runtime::Task<std::optional<std::vector<RouterContact>>>
  Builder::GetHopsForBuild()
  {
    auto filter = [r = m_router](const auto& rc) -> runtime::Task<bool> {
      if (co_await r->routerProfiling().IsBadForPath(rc.pubkey))
        co_return false;
      co_return not co_await r->IsInvalidRelay(rc.pubkey);
    };
    if (const auto maybe = co_await m_router->nodedb()->GetRandom(filter))
    {
      co_return co_await GetHopsAlignedToForBuild(maybe->pubkey);
    }
    co_return std::nullopt;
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
    const auto maybe = co_await GetHopsForBuild();
    if (not co_await BuilderActor().schedule())
      co_return;
    if (maybe)
      Build(*maybe, roles);
    else
      log::warning(log_path, "{} did not build path, no hops available.", Name());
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
      const auto maybe = co_await SelectFirstHop(exclude, coolingDown);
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

    if (co_await m_router->IsInvalidRelay(endpointRC.pubkey))
      co_return std::nullopt;
    if (not co_await BuilderActor().schedule())
      co_return std::nullopt;

    for (size_t idx = hops.size(); idx < numHops; ++idx)
    {
      if (idx + 1 == numHops)
      {
        hops.emplace_back(endpointRC);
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

          if (co_await r->routerProfiling().IsBadForPath(rc.pubkey, 1))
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
    const auto maybe = co_await GetHopsAlignedToForBuild(remote);
    if (not co_await BuilderActor().schedule())
      co_return;
    if (maybe.has_value())
    {
      log::info(log_path, "{} building path to {}", Name(), remote);
      Build(*maybe);
    }
  }

  llarp_time_t
  Builder::Now() const
  {
    return m_router->Now();
  }

  void
  Builder::Build(std::vector<RouterContact> hops, PathRole roles)
  {
    if (IsStopped())
      return;
    lastBuild = Now();
    const RouterID edge{hops[0].pubkey};
    if (not m_router->pathBuildLimiter().Attempt(edge))
    {
      log::warning(log_path, "{} building too fast to edge router {}", Name(), edge);
      return;
    }
    // async generate keys
    auto ctx = std::make_shared<AsyncPathKeyExchangeContext>();
    ctx->router = m_router;
    auto self = GetSelf();
    ctx->pathset = self;
    std::string path_shortName = "[path " + m_router->ShortName() + "-";
    path_shortName = path_shortName + std::to_string(m_router->NextPathBuildNumber()) + "]";
    auto path = std::make_shared<path::Path>(
        hops, GetWeak(), roles, std::move(path_shortName), BuilderActor());
    log::info(log_path, "{} build {}: {}", Name(), path->ShortName(), path->HopsString());

    BuilderActor().dispatch([ctx = std::move(ctx),
                             path = std::move(path),
                             loop = m_router->loop(),
                             &worker = m_router->workerActor()]() mutable {
      return BuildPathAsync(std::move(ctx), std::move(path), std::move(loop), worker);
    });
  }

  void
  Builder::HandlePathBuilt(Path_ptr p)
  {
    buildIntervalLimit = PATH_BUILD_RATE;
    m_router->routerProfiling().Actor().dispatch([profiling = &m_router->routerProfiling(), p]() {
      return profiling->MarkPathSuccess(p.get());
    });

    log::info(log_path, "{} built latency={}", p->Name(), ToString(p->intro.latency));
    m_BuildStats.success++;
  }

  void
  Builder::HandlePathBuildFailedAt(Path_ptr p, RouterID edge)
  {
    PathSet::HandlePathBuildFailedAt(p, edge);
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
    log::info(log_path, "looking up {} because of path build timeout", router);
    auto outcome = co_await m_router->rcLookupHandler().GetRC(router, true);
    if (not co_await m_router->logicActor().schedule())
      co_return;
    if (outcome.result == RCRequestResult::Success && outcome.rc)
    {
      log::info(log_path, "refreshed rc for {}", router);
      co_await m_router->nodedb()->PutIfNewer(*outcome.rc);
      co_return;
    }

    // Relays keep the nodedb from the service node list; clients purge dead hops.
    if (m_router->IsServiceNode() or m_router->IsBootstrapNode(router))
      co_return;

    const bool unusable = outcome.result == RCRequestResult::InvalidRouter
        or outcome.result == RCRequestResult::BadRC;
    if (not unusable and not co_await m_router->routerProfiling().ShouldPurge(router))
      co_return;

    log::warning(log_path, "removing router {} because of path build timeout", router);
    co_await m_router->linkManager().DeregisterPeer(router);
    if (not co_await m_router->logicActor().schedule())
      co_return;
    co_await m_router->nodedb()->Remove(router);
    if (not co_await m_router->logicActor().schedule())
      co_return;
    co_await m_router->routerProfiling().ClearProfile(router);
  }

  void
  Builder::HandlePathBuildTimeout(Path_ptr p)
  {
    m_router->routerProfiling().Actor().dispatch([profiling = &m_router->routerProfiling(), p]() {
      return profiling->MarkPathTimeout(p.get());
    });
    PathSet::HandlePathBuildTimeout(p);
    DoPathBuildBackoff();
    for (const auto& hop : p->hops)
    {
      const RouterID router{hop.rc.pubkey};
      // look up router and see if it's still on the network
      m_router->logicActor().dispatch(
          [self = GetSelf(), this, router] { return RefreshTimedOutRouter(router); });
    }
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
