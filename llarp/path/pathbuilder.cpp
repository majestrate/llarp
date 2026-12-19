#include <llarp/util/alloc.h>
#include "pathbuilder.hpp"
#include "path_context.hpp"

#include <llarp/crypto/crypto.hpp>
#include <llarp/messages/relay_commit.hpp>
#include <llarp/nodedb.hpp>
#include <llarp/util/logging.hpp>
#include <llarp/profiling.hpp>
#include <llarp/router/abstractrouter.hpp>
#include <llarp/router/i_rc_lookup_handler.hpp>
#include <llarp/util/buffer.hpp>
#include <llarp/tooling/path_event.hpp>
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
          LogError(pathset->Name(), " Failed to generate shared key for path build");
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
      if (!record.BEncode(buf))
      {
        // failed to encode?
        LogError(pathset->Name(), " Failed to generate Commit Record");
        DumpBuffer(buf);
        return false;
      }
      // use ephemeral keypair for frame
      SecretKey framekey;
      crypto->encryption_keygen(framekey);
      if (!frame.EncryptInPlace(framekey, hop.rc.enckey))
      {
        LogError(pathset->Name(), " Failed to encrypt LRCR");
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

    /// Generate all keys asynchronously and return true when all hop keys are ready on the loop.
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
      co_await worker.schedule();
      while (GenerateNextKey())
        continue;
      co_await loop->schedule();
      co_return idx == path->hops.size();
    }
  };

  static runtime::FireAndForget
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

    ctx->router->pathContext().AddOwnPath(ctx->pathset, ctx->path);
    ctx->pathset->PathBuildStarted(ctx->path);

    const RouterID remote = ctx->path->Upstream();
    // persist session with router until this path is done
    if (ctx->path)
      ctx->router->PersistSessionUntil(remote, ctx->path->ExpireTime());
    const auto status = co_await ctx->router->SendToOrQueue(remote, ctx->LRCM);
    if (status != SendStatus::Success)
    {
      ctx->path->EnterState(path::ePathFailed, ctx->router->Now());
    }
  }

  namespace path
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

    Builder::Builder(AbstractRouter* p_router, size_t pathNum, size_t hops)
        : path::PathSet{pathNum}, _run{true}, m_router{p_router}, numHops{hops}
    {
      CryptoManager::instance()->encryption_keygen(enckey);
    }

    void
    Builder::ResetInternalState()
    {
      buildIntervalLimit = PATH_BUILD_RATE;
      lastBuild = 0s;
    }

    runtime::Actor*
    Builder::BuilderActor() const
    {
      return m_router ? &m_router->logicActor() : nullptr;
    }

    runtime::FireAndForget
    Builder::Tick(llarp_time_t now)
    {
      PathSet::Tick(now);
      now = llarp::time_now_ms();
      m_router->pathBuildLimiter().Decay(now);

      ExpirePaths(now, m_router);
      if (ShouldBuildMore(now))
        BuildOne();
      TickPaths(m_router);
      if (m_BuildStats.attempts > 50)
      {
        if (m_BuildStats.SuccessRatio() <= BuildStats::MinGoodRatio && now - m_LastWarn > 5s)
        {
          LogWarn(Name(), " has a low path build success. ", m_BuildStats);
          m_LastWarn = now;
        }
      }
      return {};
    }

    runtime::Task<std::optional<RouterContact>>
    Builder::SelectFirstHop(std::set<RouterID> exclude) const
    {
      auto peers = co_await m_router->GetPeers(true);
      if (auto* actor = BuilderActor())
        co_await actor->schedule();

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

          if (BuildCooldownHit(rc.pubkey))
            continue;

          if (m_router->routerProfiling().IsBadForPath(rc.pubkey))
            continue;

          co_return rc;
        }
      }
      co_return std::nullopt;
    }

    runtime::Task<std::optional<std::vector<RouterContact>>>
    Builder::GetHopsForBuild()
    {
      auto filter = [r = m_router](const auto& rc) -> bool {
        return not r->routerProfiling().IsBadForPath(rc.pubkey);
      };
      if (const auto maybe = m_router->nodedb()->GetRandom(filter))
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

    runtime::FireAndForget
    Builder::BuildOne(PathRole roles)
    {
      auto self = GetSelf();
      if (const auto maybe = co_await GetHopsForBuild())
      {
        if (auto* actor = BuilderActor())
          co_await actor->schedule();
        Build(*maybe, roles);
      }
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
        const auto maybe = co_await SelectFirstHop(exclude);
        if (not maybe.has_value())
        {
          log::warning(log_path, "{} has no first hop candidate", Name());
          co_return std::nullopt;
        }
        hops.emplace_back(*maybe);
      };

      RouterContact endpointRC;
      if (const auto maybe = m_router->nodedb()->Get(endpoint))
      {
        endpointRC = *maybe;
      }
      else
        co_return std::nullopt;

      for (size_t idx = hops.size(); idx < numHops; ++idx)
      {
        if (idx + 1 == numHops)
        {
          hops.emplace_back(endpointRC);
        }
        else
        {
          auto filter =
              [&hops, r = m_router, endpointRC, pathConfig, exclude](const auto& rc) -> bool {
            if (exclude.count(rc.pubkey))
              return false;

            std::set<RouterContact> hopsSet;
            hopsSet.insert(endpointRC);
            hopsSet.insert(hops.begin(), hops.end());

            if (r->routerProfiling().IsBadForPath(rc.pubkey, 1))
              return false;
            for (const auto& hop : hopsSet)
            {
              if (hop.pubkey == rc.pubkey)
                return false;
            }

            hopsSet.insert(rc);
#ifndef TESTNET
            if (not pathConfig.Acceptable(hopsSet))
              return false;
#endif
            return rc.pubkey != endpointRC.pubkey;
          };

          if (const auto maybe = m_router->nodedb()->GetRandom(filter))
            hops.emplace_back(*maybe);
          else
            co_return std::nullopt;
        }
      }
      co_return hops;
    }

    runtime::FireAndForget
    Builder::BuildOneAlignedTo(RouterID remote)
    {
      auto self = GetSelf();
      if (const auto maybe = co_await GetHopsAlignedToForBuild(remote); maybe.has_value())
      {
        if (auto* actor = BuilderActor())
          co_await actor->schedule();
        LogInfo(Name(), " building path to ", remote);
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
        LogWarn(Name(), " building too fast to edge router ", edge);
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
          hops, GetWeak(), roles, std::move(path_shortName), *BuilderActor());
      LogInfo(Name(), " build ", path->ShortName(), ": ", path->HopsString());

      BuildPathAsync(std::move(ctx), std::move(path), m_router->loop(), m_router->workerActor());
    }

    void
    Builder::HandlePathBuilt(Path_ptr p)
    {
      buildIntervalLimit = PATH_BUILD_RATE;
      m_router->routerProfiling().MarkPathSuccess(p.get());

      LogInfo(p->Name(), " built latency=", ToString(p->intro.latency));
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
      LogWarn(Name(), " build interval is now ", ToString(buildIntervalLimit));
    }

    runtime::FireAndForget
    Builder::RefreshTimedOutRouter(RouterID router)
    {
      auto self = GetSelf();
      LogInfo("looking up ", router, " because of path build timeout");
      auto outcome = co_await m_router->rcLookupHandler().GetRC(router, true);
      co_await m_router->logicActor().schedule();
      if (outcome.result == RCRequestResult::Success && outcome.rc)
      {
        LogInfo("refreshed rc for ", router);
        m_router->nodedb()->PutIfNewer(*outcome.rc);
      }
    }

    void
    Builder::HandlePathBuildTimeout(Path_ptr p)
    {
      m_router->routerProfiling().MarkPathTimeout(p.get());
      PathSet::HandlePathBuildTimeout(p);
      DoPathBuildBackoff();
      for (const auto& hop : p->hops)
      {
        const RouterID router{hop.rc.pubkey};
        // look up router and see if it's still on the network
        RefreshTimedOutRouter(router);
      }
    }

    void
    Builder::ManualRebuild(size_t num, PathRole roles)
    {
      LogDebug(Name(), " manual rebuild ", num);
      while (num--)
        BuildOne(roles);
    }

  }  // namespace path
}  // namespace llarp
