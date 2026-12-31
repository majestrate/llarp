#include <llarp/util/alloc.h>
#include <llarp/service/outbound_context.hpp>
#include <llarp/service/endpoint.hpp>
#include <llarp/service/endpoint_path_builder.hpp>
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
    if (m_Paths.IsStopped())
      return true;
    markedBad = true;
    if (not currentConvoTag.IsZero() and not remoteIntro.pathID.IsZero())
    {
      if (auto p = m_Paths.GetPathByRouter(remoteIntro.router))
      {
        m_Endpoint.ResetConvoTag(currentConvoTag, std::move(p), remoteIntro.pathID);
        if (auto* r = m_Endpoint.Router())
          r->TriggerPump();
      }
    }
    return m_Paths.Stop();
  }

  bool
  OutboundContext::IsDone(llarp_time_t now) const
  {
    (void)now;
    return m_Paths.NumPaths() == 0 && m_Paths.ShouldRemove();
  }

  bool
  OutboundContext::ShouldBundleRC() const
  {
    return m_Endpoint.ShouldBundleRC();
  }

  bool
  OutboundContext::HandlePathDataDrop(path::Path_ptr p, const PathID_t& dst, uint64_t seq)
  {
    if (m_Paths.IsStopped())
      return true;
    // pick another intro
    if (dst == remoteIntro.pathID && remoteIntro.router == p->Endpoint())
    {
      log::warning(
          logcat, "{} message {} dropped by endpoint {} via {}", Name(), seq, p->Endpoint(), dst);
      markedBad = markedBad or remoteIntro.IsExpired(m_Paths.Now());
      MarkCurrentIntroBad(m_Paths.Now());
      ShiftIntroRouter(p->Endpoint());
      UpdateIntroSet();
    }
    return true;
  }

  constexpr auto OutboundContextNumPaths = 4;

  OutboundContext::OutboundContext(const IntroSet& introset, Endpoint& parent)
      : createdAt{parent.Now()}
      , remoteIdent{introset.addressKeys}
      , location{introset.addressKeys.Addr().ToKey()}
      , addr{introset.addressKeys.Addr()}
      , m_DataHandler{parent}
      , m_Endpoint{parent}
      , m_Paths{
            parent.Router(),
            OutboundContextNumPaths,
            parent.Paths().numHops,
            parent.actor(),
            OutboundPathBuilder::Hooks{
                .name = [this]() { return Name(); },
                .shouldBundleRC = [this]() { return ShouldBundleRC(); },
                .shouldBuildMore = [this](llarp_time_t now) { return ShouldBuildMore(now); },
                .getHopsForBuild = [this]() { return GetHopsForBuild(); },
                .onPathBuilt = [this](path::Path_ptr p) { HandlePathBuilt(std::move(p)); },
                .onPathBuildTimeout =
                    [this](path::Path_ptr p) { HandlePathBuildTimeout(std::move(p)); },
                .onPathBuildFailedAt =
                    [this](path::Path_ptr p, RouterID hop) {
                      HandlePathBuildFailedAt(std::move(p), hop);
                    },
                .onPathDied = [this](path::Path_ptr p) { HandlePathDied(std::move(p)); },
                .onPathDataDrop =
                    [this](path::Path_ptr p, const PathID_t& dst, uint64_t seq) {
                      return HandlePathDataDrop(std::move(p), dst, seq);
                    },
                .onHSFrame =
                    [this](path::Path_ptr p, ProtocolFrame&& f) {
                      return HandlePathHiddenServiceFrame(std::move(p), std::move(f));
                    },
                .onHSFrameFast =
                    [this](path::Path_ptr p, ProtocolFrame&& f) {
                      return HandlePathHiddenServiceFrameFast(std::move(p), std::move(f));
                    },
                .onSendPacketToRemote =
                    [this](std::span<const byte_t> pkt, ProtocolType t) {
                      SendPacketToRemote(pkt, t);
                    },
                .getSelf =
                    [this]() -> path::PathSet_ptr {
                      return path::PathSet_ptr{shared_from_this(), &m_Paths};
                    },
                .getWeak =
                    [this]() -> std::weak_ptr<path::PathSet> {
                      return std::weak_ptr<path::PathSet>{
                          path::PathSet_ptr{shared_from_this(), &m_Paths}};
                    },
            }}
      , m_Intros{
            introset,
            introset.intros.size() > 1
                ? parent.NextIntroSelectionIndex(addr, introset.intros.size())
                : size_t{0},
            m_Paths.Now()}
      , m_TX{
            m_Paths,
            parent,
            OutboundTX::Hooks{
                .selfRef = [this]() -> std::shared_ptr<void> { return shared_from_this(); },
                .weakRef = [this]() -> std::weak_ptr<void> { return weak_from_this(); },
                .introGenerated = [this]() { return IntroGenerated(); },
                .introSent = [this]() { return IntroSent(); },
                .shiftIntroRouter = [this](const RouterID& r) { ShiftIntroRouter(r); },
                .asyncGenIntro =
                    [this](std::span<const byte_t> data, ProtocolType proto) {
                      AsyncGenIntro(data, proto);
                    },
                .remoteIntroLatency = [this]() { return remoteIntro.latency; },
                .sendWriteQueues = [this]() { SendPacketsToRemote(); },
            }}
      , m_RX{
            parent,
            parent,
            *parent.Router(),
            OutboundRX::Hooks{
                .selfRef = [this]() -> std::shared_ptr<void> { return shared_from_this(); },
                .isStopped = [this]() { return m_Paths.IsStopped(); },
                .currentConvoTag = [this]() { return currentConvoTag; },
                .awaitingAuth = [this]() { return AwaitingAuth(); },
                .resolveAuth = [this](AuthResult res) { ResolveAuth(std::move(res)); },
            }}

  {
    Randomize(currentConvoTag);
    // add send and connect timeouts to the parent endpoints path alignment timeout
    // this will make it so that there is less of a chance for timing races
    sendTimeout += parent.PathAlignmentTimeout();
    connectTimeout += parent.PathAlignmentTimeout();
  }

  OutboundContext::~OutboundContext() = default;

  bool
  OutboundContext::Send(std::shared_ptr<ProtocolFrame> f, path::Path_ptr path)
  {
    return m_TX.Send(std::move(f), std::move(path), remoteIntro.pathID);
  }

  void
  OutboundContext::FlushUpstream()
  {
    m_TX.FlushUpstream();
  }

  runtime::Task<void>
  OutboundContext::FlushUpstreamAsync()
  {
    co_await m_TX.FlushUpstreamAsync();
  }

  void
  OutboundContext::AsyncEncryptAndSendTo(std::vector<std::vector<byte_t>> payloads, ProtocolType t)
  {
    m_TX.AsyncEncryptAndSendTo(
        std::move(payloads), t, remoteIdent.Addr(), remoteIntro, currentConvoTag, markedBad);
  }

  /// actually swap intros
  void
  OutboundContext::SwapIntros()
  {
    if (remoteIntro != m_Intros.nextIntro)
    {
      remoteIntro = m_Intros.nextIntro;
      m_DataHandler.PutSenderFor(currentConvoTag, m_Intros.currentIntroSet.addressKeys, false);
      m_DataHandler.PutIntroFor(currentConvoTag, remoteIntro);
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
    m_IntroLookup.OnComplete(foundIntro.has_value(), relayOrder, Name());
    if (foundIntro)
    {
      const auto outcome = m_Intros.ApplyIntroSetUpdate(
          *foundIntro, m_Paths.Now(), remoteIntro, m_Endpoint.SnodeBlacklist());
      if (outcome == OutboundIntroSelector::UpdateOutcome::IgnoredZeroTimestamp)
        log::warning(logcat, "{} got introset with zero timestamp: {}", Name(), *foundIntro);
      else if (outcome == OutboundIntroSelector::UpdateOutcome::IgnoredStale)
        log::info(logcat, "introset is old, dropping");
      else if (outcome == OutboundIntroSelector::UpdateOutcome::IgnoredExpired)
        log::error(logcat, "got expired introset from lookup from {}", endpoint);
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
    auto path = m_Paths.GetPathByRouter(remoteIntro.router);
    return path and path->IsReady();
  }

  void
  OutboundContext::ShiftIntroRouter(const RouterID r)
  {
    m_Intros.ShiftIntroRouter(r, m_Paths.Now(), remoteIntro, m_Endpoint.SnodeBlacklist());
  }

  void
  OutboundContext::HandlePathBuildTimeout(path::Path_ptr p)
  {
    if (not m_Paths.IsStopped())
      ShiftIntroRouter(p->Endpoint());
  }

  void
  OutboundContext::HandlePathBuildFailedAt(path::Path_ptr p, RouterID hop)
  {
    if (not m_Paths.IsStopped() and p->Endpoint() == hop)
    {
      // shift intro when we fail at the pivot
      ShiftIntroRouter(p->Endpoint());
    }
  }

  runtime::Task<bool>
  OutboundContext::HandlePathHiddenServiceFrame(path::Path_ptr p, service::ProtocolFrame&& frame)
  {
    return m_RX.HandlePathFrame(std::move(p), std::move(frame));
  }

  bool
  OutboundContext::HandlePathHiddenServiceFrameFast(
      path::Path_ptr p, service::ProtocolFrame&& frame)
  {
    return m_RX.HandlePathFrameFast(std::move(p), std::move(frame));
  }

  void
  OutboundContext::HandlePathBuilt(path::Path_ptr p)
  {
    if (markedBad)
    {
      // ignore new path if we are marked dead
      log::info(logcat, "{} marked bad, ignoring new path", Name());
      p->EnterState(path::ePathIgnore, m_Paths.Now());
      return;
    }
    if (p->Endpoint() == m_Intros.nextIntro.router)
    {
      SwapIntros();
      return;
    }
    // introset updates can shift m_NextIntro while a path is still building; if
    // we have no send intro yet, adopt whichever published intro this path hit.
    if (remoteIntro.router.IsZero())
    {
      if (auto intro = m_Intros.FindIntroForRouter(p->Endpoint()))
      {
        m_Intros.nextIntro = *intro;
        SwapIntros();
        return;
      }
    }
  }

  void
  OutboundContext::AsyncGenIntro(std::span<const byte_t> payload, ProtocolType t)
  {
    auto path = remoteIntro.router.IsZero() ? path::Path_ptr{}
                                            : m_Paths.GetPathByRouter(remoteIntro.router);
    m_Handshake.AsyncGenIntro(
        payload,
        t,
        m_Endpoint,
        m_DataHandler,
        remoteIdent,
        m_Intros.currentIntroSet,
        remoteIntro,
        currentConvoTag,
        std::move(path),
        Name(),
        shared_from_this(),
        [this](std::shared_ptr<ProtocolFrame> f, path::Path_ptr p) {
          return Send(std::move(f), std::move(p));
        });
  }

  bool
  OutboundContext::AwaitingAuth() const noexcept
  {
    return m_Handshake.AwaitingAuth();
  }

  void
  OutboundContext::ResolveAuth(AuthResult result)
  {
    m_Handshake.ResolveAuth(std::move(result));
  }

  void
  OutboundContext::FailPendingAuth(AuthResult result)
  {
    m_Handshake.FailPendingAuth(std::move(result));
  }

  runtime::Task<AuthResult>
  OutboundContext::AsyncSendAuth()
  {
    co_return co_await m_Handshake.AsyncSendAuth(
        m_Endpoint, remoteIdent.Addr(), [this](std::span<const byte_t> data, ProtocolType proto) {
          AsyncGenIntro(data, proto);
        });
  }

  std::string
  OutboundContext::Name() const
  {
    return "OBContext:" + m_Intros.currentIntroSet.addressKeys.Addr().ToString();
  }

  void
  OutboundContext::UpdateIntroSet()
  {
    m_IntroLookup.Update(
        m_Endpoint,
        location,
        addr,
        m_Paths.Now(),
        markedBad,
        Name(),
        [this]() -> std::shared_ptr<void> { return shared_from_this(); },
        [this](
            const Address& a,
            std::optional<IntroSet> introset,
            const RouterID& ep,
            llarp_time_t timeLeft,
            uint64_t relayOrder) {
          OnIntroSetUpdate(a, std::move(introset), ep, timeLeft, relayOrder);
        });
  }

  void
  OutboundContext::KeepAlive()
  {
    std::array<byte_t, 64> tmp;
    std::span<byte_t> buf{tmp};
    CryptoManager::instance()->randomize(buf);
    SendPacketToRemote(buf, ProtocolType::Control);
    m_LastKeepAliveAt = m_Paths.Now();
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
      if (not m_DataHandler.GetCachedSessionKeyFor(currentConvoTag, discardme))
      {
        log::error(
            logcat,
            "{} no cached key after sending intro, we are in a fugged state, oh no",
            Name());
        return true;
      }
    }

    if (m_RX.gotInboundTraffic and m_RX.lastInboundTraffic + sendTimeout <= now)
    {
      // timeout on other side
      UpdateIntroSet();
      MarkCurrentIntroBad(now);
      ShiftIntroRouter(remoteIntro.router);
    }
    // check for stale intros
    // update the introset if we think we need to
    if (remoteIntro.ExpiresSoon(now, path::intro_path_spread)
        or m_Intros.currentIntroSet.HasStaleIntros(now, path::intro_path_spread))
    {
      UpdateIntroSet();
      ShiftIntroduction(false);
    }

    if (IntroSent() and not remoteIntro.router.IsZero()
        and not m_Paths.GetPathByRouter(remoteIntro.router))
    {
      // pick another published intro that we already have a ready path toward
      Introduction chosen{};
      m_Paths.ForEachPath([this, now, &chosen](auto path) {
        if (not chosen.router.IsZero())
          return;
        if (not path or not path->IsReady() or path->ExpiresSoon(now, path::intro_path_spread))
          return;
        if (auto intro = m_Intros.FindAlternateIntroForRouter(path->Endpoint(), remoteIntro, now))
          chosen = *intro;
      });
      if (not chosen.router.IsZero())
      {
        remoteIntro = chosen;
        m_DataHandler.PutIntroFor(currentConvoTag, remoteIntro);
      }
    }
    // lookup router in intro if set and unknown
    if (not m_Intros.nextIntro.router.IsZero())
      m_Endpoint.EnsureRouterIsKnown(m_Intros.nextIntro.router);

    const auto timeout = std::max(m_TX.lastGoodSend, m_RX.lastInboundTraffic);
    if (m_TX.lastGoodSend > 0s and now >= timeout + (sendTimeout / 2))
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
    if (m_RX.lastInboundTraffic == 0s and now - createdAt > connectTimeout)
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

  runtime::Task<std::optional<std::vector<RouterContact>>>
  OutboundContext::GetHopsForBuild()
  {
    if (m_Intros.nextIntro.router.IsZero())
    {
      ShiftIntroduction(false);
    }
    if (m_Intros.nextIntro.router.IsZero())
      co_return std::nullopt;
    co_return co_await m_Paths.GetHopsAlignedToForBuild(
        m_Intros.nextIntro.router, m_Endpoint.SnodeBlacklist());
  }

  bool
  OutboundContext::ShouldBuildMore(llarp_time_t now) const
  {
    if (markedBad or m_Paths.BuildCooldownHit(now))
      return false;

    if (m_Paths.NumInStatus(path::ePathBuilding)
        >= std::max(m_Paths.numDesiredPaths / size_t{2}, size_t{1}))
      return false;

    size_t numValidPaths = 0;
    bool havePathToNextIntro = false;
    m_Paths.ForEachPath([now, this, &havePathToNextIntro, &numValidPaths](path::Path_ptr path) {
      if (not path->IsReady())
        return;
      if (path->intro.ExpiresSoon(now, path::default_lifetime - path::intro_path_spread))
        return;
      ++numValidPaths;
      if (path->intro.router == m_Intros.nextIntro.router)
        havePathToNextIntro = true;
    });
    if (numValidPaths < m_Paths.numDesiredPaths)
      return true;
    // HandlePathBuilt -> SwapIntros immediately selects a new nextIntro, so a
    // missing next-intro path with no cap would keep building for the session.
    return not havePathToNextIntro and numValidPaths < m_Paths.numDesiredPaths + 1;
  }

  void
  OutboundContext::MarkCurrentIntroBad(llarp_time_t now)
  {
    MarkIntroBad(remoteIntro, now);
  }

  bool
  OutboundContext::IsIntroBad(const Introduction& intro, llarp_time_t now) const
  {
    return m_Intros.IsIntroBad(intro, now);
  }

  void
  OutboundContext::MarkIntroBad(const Introduction& marked, llarp_time_t now)
  {
    m_Intros.MarkIntroBad(marked, now);
  }

  bool
  OutboundContext::IntroSent() const
  {
    return m_Handshake.IntroSent();
  }

  bool
  OutboundContext::IntroGenerated() const
  {
    return m_Handshake.IntroGenerated();
  }

  bool
  OutboundContext::ShiftIntroduction(bool rebuild)
  {
    const auto now = m_Paths.Now();
    const auto res =
        m_Intros.ShiftIntroduction(now, shiftTimeout, remoteIntro, m_Endpoint.SnodeBlacklist());
    if (not res.selectedRouter.IsZero())
      m_Endpoint.EnsureRouterIsKnown(res.selectedRouter);
    if (rebuild && !m_Paths.BuildCooldownHit(m_Paths.Now()))
    {
      auto& builderActor = m_Paths.BuilderActor();
      builderActor.dispatch(
          [weak = weak_from_this(),
           epWeak = m_Endpoint.GetWeak(),
           r = m_Intros.nextIntro.router]() -> runtime::Task<void> {
            auto epKeepalive = epWeak.lock();
            if (not epKeepalive)
              co_return;
            if (auto self = weak.lock())
              co_await self->m_Paths.BuildOneAlignedTo(r);
          });
    }
    return res.changed;
  }

  void
  OutboundContext::HandlePathDied(path::Path_ptr path)
  {
    if (m_Paths.IsStopped())
      return;
    // unconditionally update introset
    UpdateIntroSet();
    const RouterID endpoint{path->Endpoint()};
    // if a path to our current intro died...
    if (endpoint == remoteIntro.router)
    {
      // figure out how many paths to this router we have
      size_t num = 0;
      m_Paths.ForEachPath([&endpoint, &num](const path::Path_ptr& p) {
        if (p->Endpoint() == endpoint && p->IsReady())
          ++num;
      });
      if (num == 0)
      {
        // we have no more paths to this endpoint so we want to pivot off of it
        MarkCurrentIntroBad(m_Paths.Now());
        ShiftIntroRouter(endpoint);
        if (m_Intros.nextIntro.router != endpoint)
        {
          auto& builderActor = m_Paths.BuilderActor();
          builderActor.dispatch(
              [weak = weak_from_this(),
               epWeak = m_Endpoint.GetWeak(),
               r = m_Intros.nextIntro.router]() -> runtime::Task<void> {
                auto epKeepalive = epWeak.lock();
                if (not epKeepalive)
                  co_return;
                if (auto self = weak.lock())
                  co_await self->m_Paths.BuildOneAlignedTo(r);
              });
        }
      }
    }
  }

  void
  OutboundContext::MarkInboundTrafficVerified(llarp_time_t now)
  {
    m_RX.MarkInboundTrafficVerified(now);
  }

  bool
  OutboundContext::ShouldKeepAlive(llarp_time_t now) const
  {
    return m_RX.ShouldKeepAlive(now, sendTimeout, m_LastKeepAliveAt);
  }

  runtime::Task<void>
  OutboundContext::Tick(llarp_time_t now)
  {
    co_await m_Paths.Tick(now);
    if (m_Paths.IsStopped())
      co_return;
    m_Intros.PruneBadIntros(now);
    m_TX.TickOrderedSend();
    if (ShouldKeepAlive(now))
      KeepAlive();
  }

  runtime::Task<void>
  OutboundContext::HandleHiddenServiceFrame(path::Path_ptr p, ProtocolFrame frame)
  {
    co_await m_RX.HandleFrame(std::move(p), std::move(frame));
  }

  void
  OutboundContext::SendPacketToRemote(std::span<const byte_t> buf, service::ProtocolType t)
  {
    SendPacketToRemote(std::vector<byte_t>{buf.begin(), buf.end()}, t);
  }

  void
  OutboundContext::SendPacketToRemote(std::vector<byte_t>&& buf, service::ProtocolType t)
  {
    m_TX.EnqueuePacket(std::move(buf), t);
  }

  void
  OutboundContext::SendPacketsToRemote()
  {
    auto queues = m_TX.TakeWriteQueues();
    for (auto& [t, pkts] : queues)
      AsyncEncryptAndSendTo(std::move(pkts), t);
  }

  void
  OutboundContext::BlacklistSNode(const RouterID)
  {}

  std::shared_ptr<void>
  OutboundContext::SelfRef()
  {
    return shared_from_this();
  }

  const IntroSet&
  OutboundContext::GetCurrentIntroSet() const
  {
    return m_Intros.currentIntroSet;
  }

  llarp_time_t
  OutboundContext::RTT() const
  {
    return m_TX.estimatedRTT;
  }

  OutboundPathBuilder&
  OutboundContext::Paths() noexcept
  {
    return m_Paths;
  }

  const OutboundPathBuilder&
  OutboundContext::Paths() const noexcept
  {
    return m_Paths;
  }

  const Introduction&
  OutboundContext::NextIntro() const noexcept
  {
    return m_Intros.nextIntro;
  }

}  // namespace llarp::service
