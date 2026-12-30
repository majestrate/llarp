#include <llarp/util/alloc.h>
#include <llarp/service/outbound_context.hpp>
#include <llarp/service/async_key_exchange.hpp>
#include <llarp/service/hidden_service_address_lookup.hpp>
#include <llarp/service/endpoint.hpp>
#include <llarp/util/logging.hpp>
#include <llarp/service/endpoint_util.hpp>
#include <llarp/service/protocol_type.hpp>

#include <llarp/router/abstractrouter.hpp>
#include <llarp/nodedb.hpp>
#include <llarp/profiling.hpp>
#include <random>
#include <algorithm>

namespace llarp::service
{
  static auto logcat = log::Cat("service");

  bool
  OutboundContext::Stop()
  {
    if (IsStopped())
      return true;
    markedBad = true;
    if (not currentConvoTag.IsZero() and not remoteIntro.pathID.IsZero() and m_Endpoint)
    {
      if (auto p = GetPathByRouter(remoteIntro.router))
      {
        m_Endpoint->ResetConvoTag(currentConvoTag, std::move(p), remoteIntro.pathID);
        if (auto* r = m_Endpoint->Router())
          r->TriggerPump();
      }
    }
    return path::Builder::Stop();
  }

  bool
  OutboundContext::IsDone(llarp_time_t now) const
  {
    (void)now;
    return NumPaths() == 0 && ShouldRemove();
  }

  bool
  OutboundContext::ShouldBundleRC() const
  {
    return m_Endpoint->ShouldBundleRC();
  }

  bool
  OutboundContext::HandlePathDataDrop(path::Path_ptr p, const PathID_t& dst, uint64_t seq)
  {
    if (IsStopped())
      return true;
    // pick another intro
    if (dst == remoteIntro.pathID && remoteIntro.router == p->Endpoint())
    {
      log::warning(
          logcat, "{} message {} dropped by endpoint {} via {}", Name(), seq, p->Endpoint(), dst);
      markedBad = markedBad or remoteIntro.IsExpired(Now());
      MarkCurrentIntroBad(Now());
      ShiftIntroRouter(p->Endpoint());
      UpdateIntroSet();
    }
    return true;
  }

  constexpr auto OutboundContextNumPaths = 4;

  OutboundContext::OutboundContext(const IntroSet& introset, Endpoint* parent)
      : SendContext{introset.addressKeys, {}, this, parent}
      , path::Builder{parent->Router(), OutboundContextNumPaths, parent->numHops, parent->actor()}
      , location{introset.addressKeys.Addr().ToKey()}
      , addr{introset.addressKeys.Addr()}
      , currentIntroSet{introset}

  {
    assert(not introset.intros.empty());
    updatingIntroSet = false;

    // Distribute initial intro selections round-robin per destination from a random
    // per-Endpoint starting offset so concurrent contexts on one endpoint cannot clump
    // onto the same intro while independent endpoints still start at random intros.
    auto it = introset.intros.begin();
    if (introset.intros.size() > 1)
      it += static_cast<std::ptrdiff_t>(
          parent->NextIntroSelectionIndex(addr, introset.intros.size()));
    m_NextIntro = *it;
    Randomize(currentConvoTag);
    lastShift = Now();
    // add send and connect timeouts to the parent endpoints path alignment timeout
    // this will make it so that there is less of a chance for timing races
    sendTimeout += parent->PathAlignmentTimeout();
    connectTimeout += parent->PathAlignmentTimeout();
  }

  OutboundContext::~OutboundContext()
  {
    ResolveReadyWaiters(nullptr);
  }

  /// actually swap intros
  void
  OutboundContext::SwapIntros()
  {
    if (remoteIntro != m_NextIntro)
    {
      remoteIntro = m_NextIntro;
      m_DataHandler->PutSenderFor(currentConvoTag, currentIntroSet.addressKeys, false);
      m_DataHandler->PutIntroFor(currentConvoTag, remoteIntro);
      // if we have not made a handshake to the remote endpoint do so
      if (not IntroGenerated())
      {
        KeepAlive();
      }
    }
  }

  Address
  OutboundContext::Addr() const
  {
    return addr;
  }

  bool
  OutboundContext::OnIntroSetUpdate(
      const Address&,
      std::optional<IntroSet> foundIntro,
      const RouterID& endpoint,
      llarp_time_t,
      uint64_t relayOrder)
  {
    if (markedBad)
      return true;
    updatingIntroSet = false;
    if (foundIntro)
    {
      if (foundIntro->timestampSignedAt == 0s)
      {
        log::warning(logcat, "{} got introset with zero timestamp: {}", Name(), *foundIntro);
        return true;
      }
      if (currentIntroSet.timestampSignedAt > foundIntro->timestampSignedAt)
      {
        log::info(logcat, "introset is old, dropping");
        return true;
      }

      const llarp_time_t now = Now();
      if (foundIntro->IsExpired(now))
      {
        log::error(logcat, "got expired introset from lookup from {}", endpoint);
        return true;
      }
      currentIntroSet = *foundIntro;
      PruneBadIntros(now);
      // Preserve our current intro router when it still has a healthy, non-penalized intro in
      // the refreshed IntroSet so concurrent clients do not herd onto a single newest intro.
      const RouterID preferredRouter =
          not remoteIntro.router.IsZero() ? remoteIntro.router : m_NextIntro.router;
      Introduction kept{};
      if (not preferredRouter.IsZero() and m_Endpoint->SnodeBlacklist().count(preferredRouter) == 0)
      {
        for (const auto& intro : currentIntroSet.intros)
        {
          if (intro.router == preferredRouter and not intro.ExpiresSoon(now)
              and not IsIntroBad(intro, now) and intro.expiresAt > kept.expiresAt)
          {
            kept = intro;
          }
        }
      }
      if (not kept.router.IsZero())
      {
        m_NextIntro = kept;
      }
      else
      {
        ShiftIntroRouter(RouterID{});
      }
    }
    else if (relayOrder > 0)
    {
      ++m_LookupFails;
      log::warning(logcat, "{} failed to look up introset, fails={}", Name(), m_LookupFails);
    }
    return true;
  }

  bool
  OutboundContext::ReadyToSend() const
  {
    if (markedBad)
      return false;
    if (remoteIntro.router.IsZero() or not IntroSent())
      return false;
    auto path = GetPathByRouter(remoteIntro.router);
    return path and path->IsReady();
  }

  void
  OutboundContext::ShiftIntroRouter(const RouterID r)
  {
    const auto now = Now();
    PruneBadIntros(now);
    const auto selected = SelectDiverseIntro(r, now, /*preferSameRouter=*/false);
    if (not selected or selected->router.IsZero() or selected->ExpiresSoon(now))
      return;
    m_NextIntro = *selected;
    lastShift = now;
  }

  void
  OutboundContext::HandlePathBuildTimeout(path::Path_ptr p)
  {
    if (not IsStopped())
      ShiftIntroRouter(p->Endpoint());
    path::Builder::HandlePathBuildTimeout(p);
  }

  void
  OutboundContext::HandlePathBuildFailedAt(path::Path_ptr p, RouterID hop)
  {
    if (not IsStopped() and p->Endpoint() == hop)
    {
      // shift intro when we fail at the pivot
      ShiftIntroRouter(p->Endpoint());
    }
    path::Builder::HandlePathBuildFailedAt(p, hop);
  }

  bool
  OutboundContext::HandleStoppedHiddenServiceFrame(path::Path_ptr p, const ProtocolFrame& frame)
  {
    if (not IsStopped())
      return false;
    if (not frame.R and not currentConvoTag.IsZero() and frame.T == currentConvoTag
        and not frame.F.IsZero() and m_Endpoint)
    {
      const auto now = m_Endpoint->Now();
      if (m_LastDeadResetAt == 0s or now >= m_LastDeadResetAt + 250ms)
      {
        m_LastDeadResetAt = now;
        m_Endpoint->SendResetConvoTag(frame.T, std::move(p), frame.F);
        if (auto* r = m_Endpoint->Router())
          r->TriggerPump();
      }
    }
    return true;
  }

  runtime::Task<bool>
  OutboundContext::HandlePathHiddenServiceFrame(path::Path_ptr p, service::ProtocolFrame&& frame)
  {
    auto& epActor = m_Endpoint->actor();
    epActor.dispatch([self = shared_from_this(), p = std::move(p), f = std::move(frame)]() mutable {
      return self->HandleHiddenServiceFrame(std::move(p), std::move(f));
    });
    return runtime::make_ready_task(true);
  }

  bool
  OutboundContext::HandlePathHiddenServiceFrameFast(
      path::Path_ptr p, service::ProtocolFrame&& frame)
  {
    auto& epActor = m_Endpoint->actor();
    if (not epActor.on_actor())
      return false;
    if (HandleStoppedHiddenServiceFrame(p, frame))
      return true;
    if (not AwaitingAuth() and m_Endpoint->TryFastHiddenServiceFrame(p, frame))
      return true;
    epActor.dispatch([self = shared_from_this(), p = std::move(p), f = std::move(frame)]() mutable {
      return self->HandleHiddenServiceFrame(std::move(p), std::move(f));
    });
    return true;
  }

  void
  OutboundContext::HandlePathBuilt(path::Path_ptr p)
  {
    path::Builder::HandlePathBuilt(p);
    if (markedBad)
    {
      // ignore new path if we are marked dead
      log::info(logcat, "{} marked bad, ignoring new path", Name());
      p->EnterState(path::ePathIgnore, Now());
      return;
    }
    if (p->Endpoint() == m_NextIntro.router)
    {
      SwapIntros();
      return;
    }
    // introset updates can shift m_NextIntro while a path is still building; if
    // we have no send intro yet, adopt whichever published intro this path hit.
    if (remoteIntro.router.IsZero())
    {
      for (const auto& intro : currentIntroSet.intros)
      {
        if (intro.router == p->Endpoint())
        {
          m_NextIntro = intro;
          SwapIntros();
          return;
        }
      }
    }
  }

  void
  OutboundContext::AsyncGenIntro(std::span<const byte_t> payload, ProtocolType t)
  {
    if (generatedIntro)
    {
      log::warning(logcat, "{} dropping packet as we are not fully handshaked right now", Name());
      return;
    }
    if (remoteIntro.router.IsZero())
    {
      log::warning(logcat, "{} dropping intro frame we have no intro ready yet", Name());
      return;
    }

    auto path = GetPathByRouter(remoteIntro.router);
    if (path == nullptr)
    {
      log::error(
          logcat, "{} has no path to {} when we should have had one", Name(), remoteIntro.router);
      return;
    }
    auto frame = std::make_shared<ProtocolFrame>();
    frame->Clear();
    auto ex = std::make_shared<AsyncKeyExchange>(
        m_Endpoint->Loop(),
        remoteIdent,
        m_Endpoint->GetIdentity(),
        currentIntroSet.sntrupKey,
        remoteIntro,
        m_DataHandler,
        currentConvoTag,
        t);

    ex->msg.PutBuffer(payload);
    ex->msg.introReply = path->intro;
    frame->F = ex->msg.introReply.pathID;
    frame->R = 0;
    generatedIntro = true;
    if (t == ProtocolType::Auth)
      m_AuthState = AuthState::Pending;
    // ensure we have a sender put for this convo tag
    m_DataHandler->PutSenderFor(currentConvoTag, currentIntroSet.addressKeys, false);
    // encrypt frame async
    auto& epActor = m_Endpoint->actor();
    auto epRef = m_Endpoint->GetSelf();
    epActor.dispatch(
        [self = shared_from_this(),
         ep = std::move(epRef),
         &epActor,
         p = std::move(path),
         keyex = std::move(ex),
         f = std::move(frame),
         proto = t]() mutable -> runtime::Task<void> {
          (void)ep;
          auto encrypted = co_await keyex->EncryptAsync(self->m_Endpoint->Router(), std::move(f));
          if (not epActor.on_actor())
          {
            if (not epActor.running() or not co_await epActor.schedule())
              co_return;
          }
          if (not encrypted or not self->Send(std::move(encrypted), p))
          {
            self->generatedIntro = false;
            if (proto == ProtocolType::Auth)
              self->FailPendingAuth(
                  AuthResult{
                      .code = AuthResultCode::eAuthFailed, .reason = "failed to send auth intro"});
            co_return;
          }
          co_await self->m_Endpoint->Loop()->sleep(self->remoteIntro.latency, epActor);
          if (not epActor.on_actor())
            co_return;
          self->sentIntro = true;
        });

    log::info(logcat, "{} send intro frame T={}", Name(), currentConvoTag);
  }

  std::string
  OutboundContext::Name() const
  {
    return "OBContext:" + currentIntroSet.addressKeys.Addr().ToString();
  }

  void
  OutboundContext::UpdateIntroSet()
  {
    constexpr auto IntrosetUpdateInterval = 10s;
    const auto now = Now();
    if (updatingIntroSet or markedBad or now < m_LastIntrosetUpdateAt + IntrosetUpdateInterval)
      return;
    log::info(logcat, "{} updating introset", Name());
    m_LastIntrosetUpdateAt = now;
    // we want to use the parent endpoint's paths because outbound context
    // does not implement path::PathSet::HandleGotIntroMessage
    const auto paths = GetManyPathsWithUniqueEndpoints(m_Endpoint, 2, location);
    uint64_t relayOrder = 0;
    auto& epActor = m_Endpoint->actor();
    auto epRef = m_Endpoint->GetSelf();
    for (const auto& path : paths)
    {
      auto* job = new HiddenServiceAddressLookup(
          m_Endpoint,
          location,
          PubKey{addr.as_array()},
          path->Endpoint(),
          relayOrder,
          m_Endpoint->GenTXID(),
          (IntrosetUpdateInterval / 2) + (2 * path->intro.latency) + IntrosetLookupGraceInterval);
      relayOrder++;
      updatingIntroSet = true;
      epActor.dispatch(
          [self = shared_from_this(), ep = epRef, &epActor, lookup = job, p = path]() mutable
              -> runtime::Task<void> {
            (void)ep;
            auto res = co_await lookup->Run(std::move(p), self->m_Endpoint->Router());
            if (not epActor.on_actor())
            {
              if (not epActor.running() or not co_await epActor.schedule())
                co_return;
            }
            if (not res)
            {
              self->updatingIntroSet = false;
              co_return;
            }
            self->OnIntroSetUpdate(
                res->remote,
                std::move(res->introset),
                res->endpoint,
                res->timeLeft,
                res->relayOrder);
          });
    }
  }

  void
  OutboundContext::KeepAlive()
  {
    std::array<byte_t, 64> tmp;
    std::span<byte_t> buf{tmp};
    CryptoManager::instance()->randomize(buf);
    SendPacketToRemote(buf, ProtocolType::Control);
    m_LastKeepAliveAt = Now();
  }

  bool
  OutboundContext::Pump(llarp_time_t now)
  {
    if (markedBad)
      return true;

    if (ReadyToSend())
    {
      // if we dont have a cached session key after sending intro we are in a fugged state so
      // expunge
      SharedSecret discardme;
      if (not m_DataHandler->GetCachedSessionKeyFor(currentConvoTag, discardme))
      {
        log::error(
            logcat,
            "{} no cached key after sending intro, we are in a fugged state, oh no",
            Name());
        return true;
      }
      m_Endpoint->InformPathToService(Addr(), this);
    }

    if (m_GotInboundTraffic and m_LastInboundTraffic + sendTimeout <= now)
    {
      // timeout on other side
      UpdateIntroSet();
      MarkCurrentIntroBad(now);
      ShiftIntroRouter(remoteIntro.router);
    }
    // check for stale intros
    // update the introset if we think we need to
    if (remoteIntro.ExpiresSoon(now, path::intro_path_spread)
        or currentIntroSet.HasStaleIntros(now, path::intro_path_spread))
    {
      UpdateIntroSet();
      ShiftIntroduction(false);
    }

    if (IntroSent() and not remoteIntro.router.IsZero() and not GetPathByRouter(remoteIntro.router))
    {
      // pick another published intro that we already have a ready path toward
      Introduction chosen{};
      ForEachPath([this, now, &chosen](auto path) {
        if (not chosen.router.IsZero())
          return;
        if (not path or not path->IsReady() or path->ExpiresSoon(now, path::intro_path_spread))
          return;
        for (const auto& intro : currentIntroSet.intros)
        {
          if (intro.router == path->Endpoint() and intro != remoteIntro
              and not intro.ExpiresSoon(now))
          {
            chosen = intro;
            return;
          }
        }
      });
      if (not chosen.router.IsZero())
      {
        remoteIntro = chosen;
        m_DataHandler->PutIntroFor(currentConvoTag, remoteIntro);
      }
    }
    // lookup router in intro if set and unknown
    if (not m_NextIntro.router.IsZero())
      m_Endpoint->EnsureRouterIsKnown(m_NextIntro.router);

    if (ReadyToSend() and not m_ReadyWaiters.empty())
    {
      const auto path = GetPathByRouter(remoteIntro.router);
      if (not path)
      {
        log::warning(logcat, "{} ready but no path to {} ???", Name(), remoteIntro.router);
        return true;
      }
      ResolveReadyWaiters(this);
    }

    const auto timeout = std::max(lastGoodSend, m_LastInboundTraffic);
    if (lastGoodSend > 0s and now >= timeout + (sendTimeout / 2))
    {
      // send a keep alive to keep this session alive
      if (markedBad)
      {
        log::warning(logcat, "{} keepalive timeout hit", Name());
        return true;
      }
      KeepAlive();
    }

    // check for half open state where we can send but we get nothing back
    if (m_LastInboundTraffic == 0s and now - createdAt > connectTimeout)
    {
      log::warning(logcat, "{} half open state, we can send but we got nothing back", Name());
      return true;
    }
    // if we are dead return true so we are removed
    const bool removeIt = timeout > 0s ? (now >= timeout && now - timeout > sendTimeout)
                                       : (now >= createdAt && now - createdAt > connectTimeout);
    if (removeIt)
    {
      log::info(logcat, "{} session is stale", Name());
      return true;
    }
    return false;
  }

  void
  OutboundContext::ResolveReadyWaiters(OutboundContext* result)
  {
    auto waiters = std::move(m_ReadyWaiters);
    m_ReadyWaiters.clear();
    for (auto* w : waiters)
    {
      if (w and not w->resolved)
      {
        w->resolved = true;
        w->result = result;
        if (w->handle)
          w->handle.resume();
      }
    }
  }

  runtime::Task<void>
  OutboundContext::WaitReadyTimeout(
      EventLoop_ptr loop,
      std::shared_ptr<path::PathSet> epKeepAlive,
      runtime::Actor& resumeOn,
      std::weak_ptr<OutboundContext> weak,
      llarp_time_t sleep_for)
  {
    co_await loop->sleep(sleep_for, resumeOn);
    if (not resumeOn.on_actor())
      co_return;
    auto ctx = weak.lock();
    if (not ctx or ctx->m_ReadyWaiters.empty())
      co_return;
    if (ctx->ReadyToSend())
    {
      ctx->ResolveReadyWaiters(ctx.get());
      co_return;
    }
    log::warning(logcat, "{} did not obtain session in time", ctx->Name());
    ctx->ResolveReadyWaiters(nullptr);
    (void)epKeepAlive;
  }

  runtime::Task<OutboundContext*>
  OutboundContext::WaitUntilReady(llarp_time_t timeout)
  {
    if (ReadyToSend())
      co_return this;

    struct Awaiter
    {
      OutboundContext& self;
      llarp_time_t delay;
      ReadyWaiter waiter;

      bool
      await_ready() const noexcept
      {
        return false;
      }

      void
      await_suspend(std::coroutine_handle<> h)
      {
        waiter.handle = h;
        const bool first = self.m_ReadyWaiters.empty();
        self.m_ReadyWaiters.push_back(&waiter);
        if (first)
        {
          auto epRef = self.m_Endpoint ? self.m_Endpoint->GetSelf() : nullptr;
          auto& builderActor = self.BuilderActor();
          self.m_router->loop()->spawn(WaitReadyTimeout(
              self.m_router->loop(), std::move(epRef), builderActor, self.weak_from_this(), delay));
        }
      }

      OutboundContext*
      await_resume() const noexcept
      {
        return waiter.result;
      }
    };

    co_return co_await Awaiter{.self = *this, .delay = timeout, .waiter = {}};
  }

  runtime::Task<std::optional<std::vector<RouterContact>>>
  OutboundContext::GetHopsForBuild()
  {
    if (m_NextIntro.router.IsZero())
    {
      ShiftIntroduction(false);
    }
    if (m_NextIntro.router.IsZero())
      co_return std::nullopt;
    co_return co_await GetHopsAlignedToForBuild(m_NextIntro.router, m_Endpoint->SnodeBlacklist());
  }

  bool
  OutboundContext::ShouldBuildMore(llarp_time_t now) const
  {
    if (markedBad or path::Builder::BuildCooldownHit(now))
      return false;

    if (NumInStatus(path::ePathBuilding) >= std::max(numDesiredPaths / size_t{2}, size_t{1}))
      return false;

    size_t numValidPaths = 0;
    bool havePathToNextIntro = false;
    ForEachPath([now, this, &havePathToNextIntro, &numValidPaths](path::Path_ptr path) {
      if (not path->IsReady())
        return;
      if (path->intro.ExpiresSoon(now, path::default_lifetime - path::intro_path_spread))
        return;
      ++numValidPaths;
      if (path->intro.router == m_NextIntro.router)
        havePathToNextIntro = true;
    });
    if (numValidPaths < numDesiredPaths)
      return true;
    // HandlePathBuilt -> SwapIntros immediately selects a new m_NextIntro, so a
    // missing next-intro path with no cap would keep building for the session.
    return not havePathToNextIntro and numValidPaths < numDesiredPaths + 1;
  }

  void
  OutboundContext::MarkCurrentIntroBad(llarp_time_t now)
  {
    MarkIntroBad(remoteIntro, now);
  }

  void
  OutboundContext::PruneBadIntros(llarp_time_t now)
  {
    std::erase_if(m_BadIntros, [now](const auto& kv) { return kv.second.expiresAt <= now; });
  }

  bool
  OutboundContext::IsIntroBad(const Introduction& intro, llarp_time_t now) const
  {
    if (const auto itr = m_BadIntros.find(intro); itr != m_BadIntros.end())
      return now < itr->second.expiresAt;
    return false;
  }

  std::optional<Introduction>
  OutboundContext::SelectDiverseIntro(
      const RouterID& avoidRouter, llarp_time_t now, bool preferSameRouter) const
  {
    const auto& blacklist = m_Endpoint->SnodeBlacklist();
    std::vector<Introduction> healthyOther;
    std::vector<Introduction> healthyAny;
    std::vector<std::pair<uint32_t, Introduction>> penalizedOther;
    std::vector<std::pair<uint32_t, Introduction>> penalizedAny;
    Introduction renewedSame{};

    for (const auto& intro : currentIntroSet.intros)
    {
      if (intro.router.IsZero() or intro.ExpiresSoon(now))
        continue;
      if (blacklist.count(intro.router) != 0)
        continue;

      const auto badItr = m_BadIntros.find(intro);
      const bool isBad = (badItr != m_BadIntros.end() and now < badItr->second.expiresAt);
      const bool avoided = (not avoidRouter.IsZero() and intro.router == avoidRouter);

      if (not isBad)
      {
        if (preferSameRouter and not remoteIntro.router.IsZero() and not avoided
            and intro.router == remoteIntro.router and intro.expiresAt > m_NextIntro.expiresAt
            and intro.expiresAt > renewedSame.expiresAt)
        {
          renewedSame = intro;
        }
        if (not avoided)
          healthyOther.push_back(intro);
        healthyAny.push_back(intro);
      }
      else
      {
        const uint32_t strikes = badItr->second.strikes;
        if (not avoided)
          penalizedOther.emplace_back(strikes, intro);
        penalizedAny.emplace_back(strikes, intro);
      }
    }

    if (not renewedSame.router.IsZero())
      return renewedSame;

    auto pickRandom = [](const std::vector<Introduction>& pool) -> std::optional<Introduction> {
      if (pool.empty())
        return std::nullopt;
      if (pool.size() == 1)
        return pool.front();
      CSRNG rng{};
      const size_t idx = std::uniform_int_distribution<size_t>{0, pool.size() - 1}(rng);
      return pool[idx];
    };

    if (not healthyOther.empty())
      return pickRandom(healthyOther);
    if (not healthyAny.empty())
      return pickRandom(healthyAny);

    auto pickLeastPenalized = [&](const std::vector<std::pair<uint32_t, Introduction>>& pool)
        -> std::optional<Introduction> {
      if (pool.empty())
        return std::nullopt;
      uint32_t minStrikes = pool.front().first;
      for (const auto& [s, _] : pool)
        minStrikes = std::min(minStrikes, s);
      std::vector<Introduction> best;
      for (const auto& [s, intro] : pool)
      {
        if (s == minStrikes)
          best.push_back(intro);
      }
      return pickRandom(best);
    };

    if (auto fallback = pickLeastPenalized(penalizedOther))
      return fallback;
    return pickLeastPenalized(penalizedAny);
  }

  void
  OutboundContext::MarkIntroBad(const Introduction& marked, llarp_time_t now)
  {
    if (marked.router.IsZero())
      return;
    PruneBadIntros(now);
    auto& entry = m_BadIntros[marked];
    entry.strikes = std::min<uint32_t>(entry.strikes + 1, 8);
    const auto ttl = std::min(BadIntroMaxTTL, BadIntroBaseTTL * entry.strikes);
    entry.expiresAt = now + ttl;
  }

  bool
  OutboundContext::IntroSent() const
  {
    return sentIntro;
  }

  bool
  OutboundContext::IntroGenerated() const
  {
    return generatedIntro;
  }

  bool
  OutboundContext::ShiftIntroduction(bool rebuild)
  {
    const auto now = Now();
    if (abs(now - lastShift) < shiftTimeout)
      return false;
    PruneBadIntros(now);

    const bool currentBad = IsIntroBad(remoteIntro, now);
    const RouterID avoidRouter = currentBad ? remoteIntro.router : RouterID{};
    const auto selected = SelectDiverseIntro(avoidRouter, now, /*preferSameRouter=*/not currentBad);
    if (not selected or selected->router.IsZero())
      return false;

    m_Endpoint->EnsureRouterIsKnown(selected->router);
    const bool changed = (*selected != m_NextIntro or (currentBad and *selected != remoteIntro));
    const bool shifted = (selected->router != m_NextIntro.router);
    m_NextIntro = *selected;
    if (shifted)
      lastShift = now;
    if (rebuild && !BuildCooldownHit(Now()))
    {
      auto& builderActor = BuilderActor();
      builderActor.dispatch(
          [weak = weak_from_this(), r = m_NextIntro.router]() -> runtime::Task<void> {
            if (auto self = weak.lock())
              co_await self->BuildOneAlignedTo(r);
          });
    }
    return changed;
  }

  void
  OutboundContext::HandlePathDied(path::Path_ptr path)
  {
    if (IsStopped())
      return;
    // unconditionally update introset
    UpdateIntroSet();
    const RouterID endpoint{path->Endpoint()};
    // if a path to our current intro died...
    if (endpoint == remoteIntro.router)
    {
      // figure out how many paths to this router we have
      size_t num = 0;
      ForEachPath([&](const path::Path_ptr& p) {
        if (p->Endpoint() == endpoint && p->IsReady())
          ++num;
      });
      if (num == 0)
      {
        // we have no more paths to this endpoint so we want to pivot off of it
        MarkCurrentIntroBad(Now());
        ShiftIntroRouter(endpoint);
        if (m_NextIntro.router != endpoint)
        {
          auto& builderActor = BuilderActor();
          builderActor.dispatch(
              [weak = weak_from_this(), r = m_NextIntro.router]() -> runtime::Task<void> {
                if (auto self = weak.lock())
                  co_await self->BuildOneAlignedTo(r);
              });
        }
      }
    }
  }

  void
  OutboundContext::MarkInboundTrafficVerified(llarp_time_t now)
  {
    m_LastInboundTraffic = now;
    m_GotInboundTraffic = true;
  }

  bool
  OutboundContext::ShouldKeepAlive(llarp_time_t now) const
  {
    const auto SendKeepAliveInterval = sendTimeout / 2;
    if (not m_GotInboundTraffic)
      return false;
    if (m_LastInboundTraffic == 0s)
      return false;
    return (now - m_LastKeepAliveAt) >= SendKeepAliveInterval;
  }

  runtime::Task<void>
  OutboundContext::Tick(llarp_time_t now)
  {
    co_await path::Builder::Tick(now);
    if (IsStopped())
      co_return;
    PruneBadIntros(now);
    TickOrderedSend();
    if (ShouldKeepAlive(now))
      KeepAlive();
  }

  runtime::Task<void>
  OutboundContext::HandleHiddenServiceFrame(path::Path_ptr p, ProtocolFrame frame)
  {
    auto self = shared_from_this();
    auto& epActor = m_Endpoint->actor();
    co_await epActor.schedule();
    if (HandleStoppedHiddenServiceFrame(p, frame))
      co_return;
    const bool matchesCurrent = not currentConvoTag.IsZero() and frame.T == currentConvoTag;
    if (frame.R)
    {
      // handle discard
      ServiceInfo si;
      if (!m_Endpoint->GetSenderFor(frame.T, si))
      {
        log::warning(logcat, "no sender for T={}", frame.T);
        co_return;
      }
      // verify source
      if (!frame.Verify(si))
      {
        log::warning(logcat, "signature verification failed, T={}", frame.T);
        co_return;
      }
      if (matchesCurrent)
        MarkInboundTrafficVerified(m_Endpoint->Now());
      // remove convotag it doesn't exist
      log::warning(logcat, "remove convotag T={} R={}", frame.T, frame.R);

      AuthResult result{AuthResultCode::eAuthFailed, "unknown reason"};
      if (const auto maybe = AuthResultCodeFromInt(frame.R))
        result.code = *maybe;
      SharedSecret sessionKey{};
      if (m_DataHandler->GetCachedSessionKeyFor(frame.T, sessionKey))
      {
        std::vector<ProtocolMessage> msgs{};
        if (frame.DecryptPayloadInto(sessionKey, msgs))
        {
          for (const auto& msg : msgs)
          {
            if (msg.proto == ProtocolType::Auth and not msg.payload.empty())
            {
              result.reason = std::string{
                  reinterpret_cast<const char*>(msg.payload.data()), msg.payload.size()};
              break;
            }
          }
        }
      }

      m_Endpoint->RemoveConvoTag(frame.T);
      if (matchesCurrent)
        ResolveAuth(std::move(result));
      co_return;
    }
    const auto& ident = m_Endpoint->GetIdentity();
    const bool need_auth_result = matchesCurrent and AwaitingAuth();
    auto msgs = co_await frame.AsyncDecryptAndVerify(
        m_Endpoint->Loop(), p, ident, m_Endpoint, need_auth_result);
    if (not msgs)
    {
      log::error(logcat, "failed to decrypt and verify frame");
      if (not frame.T.IsZero() and not m_Endpoint->HasConvoTag(frame.T))
      {
        log::warning(logcat, "resetting unknown convotag T={}", frame.T);
        m_Endpoint->SendResetConvoTag(frame.T, std::move(p), frame.F);
      }
      co_return;
    }
    if (matchesCurrent)
      MarkInboundTrafficVerified(m_Endpoint->Now());
    if (need_auth_result and AwaitingAuth())
    {
      for (const auto& msg : *msgs)
      {
        if (msg->proto != ProtocolType::Auth)
          continue;
        AuthResult result{.code = AuthResultCode::eAuthAccepted, .reason = "OK"};
        if (not msg->payload.empty())
        {
          result.reason =
              std::string{reinterpret_cast<const char*>(msg->payload.data()), msg->payload.size()};
        }
        ResolveAuth(std::move(result));
        break;
      }
    }
  }

  void
  OutboundContext::SendPacketToRemote(std::span<const byte_t> buf, service::ProtocolType t)
  {
    SendPacketToRemote(std::vector<byte_t>{buf.begin(), buf.end()}, t);
  }

  void
  OutboundContext::SendPacketToRemote(std::vector<byte_t>&& buf, service::ProtocolType t)
  {
    m_WriteQueues[t].emplace_back(std::move(buf));
    if (not m_SendScheduled.exchange(true, std::memory_order_acq_rel))
    {
      auto& epActor = m_Endpoint->actor();
      epActor.dispatch([weak = weak_from_this(), &epActor]() -> runtime::Task<void> {
        auto self = weak.lock();
        if (not self)
          co_return;
        if (not co_await epActor.defer())
          co_return;
        self->m_SendScheduled.store(false, std::memory_order_release);
        self->SendPacketsToRemote();
      });
    }
  }

  void
  OutboundContext::SendPacketsToRemote()
  {
    for (auto& [t, pkts] : m_WriteQueues)
      AsyncEncryptAndSendTo(std::move(pkts), t);

    m_WriteQueues.clear();
  }

  void
  OutboundContext::BlacklistSNode(const RouterID)
  {}

  path::PathSet_ptr
  OutboundContext::GetSelf()
  {
    return shared_from_this();
  }

  std::shared_ptr<void>
  OutboundContext::SelfRef()
  {
    return shared_from_this();
  }

  std::weak_ptr<path::PathSet>
  OutboundContext::GetWeak()
  {
    return weak_from_this();
  }

  const IntroSet&
  OutboundContext::GetCurrentIntroSet() const
  {
    return currentIntroSet;
  }

}  // namespace llarp::service
