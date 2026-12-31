#include <llarp/util/alloc.h>
#include <llarp/exit/session.hpp>

#include <llarp/crypto/crypto.hpp>
#include <llarp/crypto/keyfile.hpp>
#include <llarp/endpoint_base.hpp>
#include <llarp/exit/exit_messages.hpp>
#include <llarp/messages/relay.hpp>
#include <llarp/net/ip_packet.hpp>
#include <llarp/nodedb.hpp>
#include <llarp/path/path_context.hpp>
#include <llarp/path/path.hpp>
#include <llarp/router/abstractrouter.hpp>
#include <llarp/runtime/broadcast.hpp>
#include <llarp/util/logging.hpp>
#include <llarp/vpn/i_packet_sink.hpp>
#include <ranges>
#include <utility>

namespace llarp::exit
{
  static auto logcat = log::Cat("exit");

  BaseSession::BaseSession(
      const llarp::RouterID& routerId,
      std::shared_ptr<vpn::IPacketSink> sink,
      AbstractRouter* r,
      size_t numpaths,
      size_t hoplen,
      EndpointBase* parent)
      : llarp::path::Builder{
            r,
            numpaths,
            hoplen,
            (parent and parent->owningActor()) ? *parent->owningActor() : r->logicActor()}
      , m_ExitRouter{routerId}
      , m_PacketSink{std::move(sink)}
      , m_Counter{0}
      , m_LastUse{r->Now()}
      , m_BundleRC{false}
  {
    CryptoManager::instance()->identity_keygen(m_ExitIdentity);
  }

  BaseSession::~BaseSession()
  {
    try
    {
      CallPendingCallbacks(false);
    }
    catch (const std::exception& e)
    {
      log::debug(logcat, "ignoring exception in ~BaseSession: {}", e.what());
    }
  }

  void
  BaseSession::HandlePathDied(path::Path_ptr p)
  {
    p->Rebuild();
  }

  bool
  BaseSession::LoadIdentityFromFile(const char* fname)
  {
    return LoadKeyFromFile(m_ExitIdentity, fs::path{fname});
  }

  bool
  BaseSession::ShouldBuildMore(llarp_time_t now) const
  {
    if (BuildCooldownHit(now))
      return false;
    const size_t expect = (1 + (numDesiredPaths / 2));
    // check 30 seconds into the future and see if we need more paths
    const llarp_time_t future = now + 30s + buildIntervalLimit;
    return NumPathsExistingAt(future) < expect;
  }

  void
  BaseSession::BlacklistSNode(const RouterID snode)
  {
    m_SnodeBlacklist.insert(std::move(snode));
  }

  runtime::Task<std::optional<std::vector<RouterContact>>>
  BaseSession::GetHopsForBuild()
  {
    if (numHops == 1)
    {
      if (auto maybe = co_await m_router.nodedb()->Get(m_ExitRouter))
        co_return std::vector<RouterContact>{*maybe};
      co_return std::nullopt;
    }
    else
      co_return co_await GetHopsAlignedToForBuild(m_ExitRouter);
  }

  void
  BaseSession::HandlePathBuilt(llarp::path::Path_ptr p)
  {
    path::Builder::HandlePathBuilt(p);

    routing::ObtainExitMessage obtain;
    obtain.T = llarp::randint();
    PopulateRequest(obtain);
    auto self_ptr = shared_from_this();
    auto& pathActor = p->owningActor();
    pathActor.dispatch(
        [path = std::move(p),
         req = std::move(obtain),
         self = std::move(self_ptr)]() mutable -> runtime::Task<void> {
          req.S = path->NextSeqNo();
          if (!req.Sign(self->m_ExitIdentity))
          {
            log::error(logcat, "Failed to sign exit request");
            co_return;
          }
          log::info(logcat, "asking {} for exit", self->m_ExitRouter);
          auto backoff = co_await path->ObtainExit(std::move(req), &self->m_router);
          if (not backoff)
          {
            log::error(logcat, "failed to send exit request");
            co_return;
          }
          auto& builderActor = self->BuilderActor();
          co_await builderActor.invoke(
              [&self, &path, &backoff]() { self->HandleGotExit(path, *backoff); });
        });
  }

  BaseSession::ReadyWaiter::ReadyWaiter(BaseSession& o) noexcept : owner{o}
  {}

  BaseSession::ReadyWaiter::~ReadyWaiter()
  {
    if (registered)
    {
      std::erase(owner.m_PendingWaiters, this);
      registered = false;
    }
  }

  void
  BaseSession::ReadyWaiter::await_suspend(std::coroutine_handle<> h)
  {
    resolver.handle = h;
    owner.m_PendingWaiters.push_back(this);
    registered = true;
  }

  BaseSession_ptr
  BaseSession::ReadyWaiter::await_resume()
  {
    if (not resolver.status and owner.IsReady())
      return owner.shared_from_this();
    return std::move(resolver.status);
  }

  bool
  BaseSession::HandleGotExit(llarp::path::Path_ptr p, llarp_time_t b)
  {
    if (b == 0s)
    {
      log::info(logcat, "obtained an exit via {}", p->Endpoint());
      m_CurrentPath = p->RXID();
      CallPendingCallbacks(true);
    }
    return true;
  }

  void
  BaseSession::CallPendingCallbacks(bool success)
  {
    if (m_PendingWaiters.empty())
      return;

    auto waiters = std::exchange(m_PendingWaiters, {});
    for (auto* w : waiters)
      w->registered = false;
    auto self = success ? shared_from_this() : nullptr;
    runtime::broadcast(
        waiters | std::views::transform([](ReadyWaiter* w) { return &w->resolver; }), self);
  }

  void
  BaseSession::ResetInternalState()
  {
    auto sendExitClose = [&](const llarp::path::Path_ptr p) {
      constexpr auto roles = llarp::path::ePathRoleExit | llarp::path::ePathRoleSVC;
      if (p->SupportsAnyRoles(roles))
      {
        log::info(logcat, "{} closing exit path", p->Name());
        routing::CloseExitMessage msg;
        if (msg.Sign(m_ExitIdentity))
        {
          auto& pathActor = p->owningActor();
          if (pathActor.running())
          {
            try
            {
              pathActor.dispatch(
                  [path = p, msg = std::move(msg), router = &m_router, clearRoles = roles]()
                      -> runtime::Task<void> {
                    if (co_await path->SendExitClose(msg, router))
                      path->ClearRoles(clearRoles);
                    else
                      log::warning(logcat, "{} failed to send exit close message", path->Name());
                  });
            }
            catch (const runtime::ActorNotRunning&)
            {
              log::debug(logcat, "{} path actor stopped before sending exit close", p->Name());
            }
          }
        }
        else
          log::warning(logcat, "{} failed to send exit close message", p->Name());
      }
    };
    ForEachPath(sendExitClose);
    path::Builder::ResetInternalState();
  }

  bool
  BaseSession::Stop()
  {
    CallPendingCallbacks(false);
    auto sendExitClose = [&](const path::Path_ptr p) {
      if (p->SupportsAnyRoles(path::ePathRoleExit))
      {
        log::info(logcat, "{} closing exit path", p->Name());
        routing::CloseExitMessage msg;
        if (msg.Sign(m_ExitIdentity))
        {
          auto& pathActor = p->owningActor();
          if (pathActor.running())
          {
            try
            {
              pathActor.dispatch(
                  [path = p, msg = std::move(msg), router = &m_router]() -> runtime::Task<void> {
                    if (not co_await path->SendExitClose(msg, router))
                      log::warning(logcat, "{} failed to send exit close message", path->Name());
                  });
            }
            catch (const runtime::ActorNotRunning&)
            {
              log::debug(logcat, "{} path actor stopped before sending exit close", p->Name());
            }
          }
        }
        else
          log::warning(logcat, "{} failed to send exit close message", p->Name());
      }
    };
    ForEachPath(sendExitClose);
    m_router.pathContext().RemovePathSet(shared_from_this());
    return path::Builder::Stop();
  }

  bool
  BaseSession::HandlePathExitTraffic(
      llarp::path::Path_ptr path,
      std::span<const byte_t> buf,
      uint64_t counter,
      service::ProtocolType t)
  {
    const service::ConvoTag tag{path->RXID().as_array()};

    if (t == service::ProtocolType::QUIC)
    {
      return false;
    }

    if (m_PacketSink)
    {
      llarp::net::IPPacket pkt{buf};
      if (pkt.empty())
        return false;
      m_LastUse = m_router.Now();
      m_Downstream.emplace(counter, pkt);
      return true;
    }
    return false;
  }

  bool
  BaseSession::HandlePathDataDrop(llarp::path::Path_ptr p, const PathID_t& path, uint64_t s)
  {
    log::error(logcat, "dropped traffic on exit {} S={} P={}", m_ExitRouter, s, path);
    p->EnterState(path::ePathIgnore, m_router.Now());
    return true;
  }

  bool
  BaseSession::QueueUpstreamTraffic(
      llarp::net::IPPacket pkt, const size_t N, service::ProtocolType t)
  {
    auto& queue = m_Upstream[pkt.size() / N];
    // queue overflow
    if (queue.size() >= MaxUpstreamQueueLength)
      return false;
    if (queue.size() == 0)
    {
      queue.emplace_back();
      queue.back().protocol = t;
      return queue.back().PutBuffer(std::span<const byte_t>{pkt.data(), pkt.size()}, m_Counter++);
    }
    auto& back = queue.back();
    // pack to nearest N
    if (back.Size() + pkt.size() > N)
    {
      queue.emplace_back();
      queue.back().protocol = t;
      return queue.back().PutBuffer(std::span<const byte_t>{pkt.data(), pkt.size()}, m_Counter++);
    }
    back.protocol = t;
    return back.PutBuffer(std::span<const byte_t>{pkt.data(), pkt.size()}, m_Counter++);
  }

  bool
  BaseSession::IsReady() const
  {
    if (m_CurrentPath.IsZero())
      return false;
    const size_t expect = (1 + (numDesiredPaths / 2));
    return AvailablePaths(llarp::path::ePathRoleExit) >= expect;
  }

  bool
  BaseSession::IsExpired(llarp_time_t now) const
  {
    return now > m_LastUse && now - m_LastUse >= LifeSpan;
  }

  bool
  BaseSession::UrgentBuild(llarp_time_t now) const
  {
    if (BuildCooldownHit(now))
      return false;
    if (IsReady() and NumInStatus(path::ePathBuilding) < numDesiredPaths)
      return path::Builder::UrgentBuild(now);
    return false;
  }

  runtime::Task<void>
  BaseSession::LookupAndConnectExit()
  {
    auto self = shared_from_this();
    auto results = co_await m_router.LookupRouter(m_ExitRouter);
    auto& logicActor = m_router.logicActor();
    co_await logicActor.invoke([this, &results]() {
      if (not results.empty())
        m_router.TryConnectAsync(results[0], 5);
    });
  }

  bool
  BaseSession::FlushUpstream()
  {
    auto now = m_router.Now();
    auto path = PickEstablishedPath(llarp::path::ePathRoleExit);
    if (path)
    {
      std::vector<routing::TransferTrafficMessage> batch;
      for (auto& [i, queue] : m_Upstream)
      {
        while (queue.size())
        {
          batch.emplace_back(std::move(queue.front()));
          queue.pop_front();
        }
      }
      if (not batch.empty())
      {
        auto& actor = path->owningActor();
        actor.dispatch(
            [p = std::move(path),
             msgs = std::move(batch),
             router = &m_router]() mutable -> runtime::Task<void> {
              for (auto& msg : msgs)
              {
                msg.S = p->NextSeqNo();
                (void)co_await p->SendRoutingMessage(msg, router);
              }
            });
      }
    }
    else
    {
      if (m_Upstream.size())
        log::warning(logcat, "no path for exit session");
      // discard upstream
      for (auto& [i, queue] : m_Upstream)
        queue.clear();
      m_Upstream.clear();
      if (numHops == 1)
      {
        auto& logicActor = m_router.logicActor();
        logicActor.dispatch(
            [weak = weak_from_this(), r = &m_router, &logicActor, exitRouter = m_ExitRouter]()
                -> runtime::Task<void> {
              auto self = weak.lock();
              if (not self)
                co_return;
              if (const auto maybe = co_await r->nodedb()->Get(exitRouter); maybe.has_value())
              {
                co_await logicActor.invoke([r, &maybe]() { r->TryConnectAsync(*maybe, 5); });
                co_return;
              }
              auto& builderActor = self->BuilderActor();
              co_await builderActor.invoke(
                  [&self]() -> runtime::Task<void> { co_await self->LookupAndConnectExit(); });
            });
      }
      else if (UrgentBuild(now))
      {
        auto& builderActor = BuilderActor();
        builderActor.dispatch(
            [weak = weak_from_this(), exitRouter = m_ExitRouter]() -> runtime::Task<void> {
              if (auto self = weak.lock())
                co_await self->BuildOneAlignedTo(exitRouter);
            });
      }
    }
    return true;
  }

  void
  BaseSession::FlushDownstream()
  {
    if (not m_PacketSink or m_Downstream.empty())
      return;
    std::vector<net::IPPacket> packets;
    packets.reserve(m_Downstream.size());
    while (not m_Downstream.empty())
    {
      packets.push_back(std::move(const_cast<net::IPPacket&>(m_Downstream.top().second)));
      m_Downstream.pop();
    }
    auto& builderActor = BuilderActor();
    builderActor.dispatch(
        [sink = m_PacketSink, pkts = std::move(packets)]() mutable -> runtime::Task<void> {
          std::vector<std::span<const byte_t>> spans;
          spans.reserve(pkts.size());
          for (const auto& pkt : pkts)
            spans.push_back(pkt.ConstBuffer());
          (void)co_await sink->WritePackets(spans);
        });
  }

  SNodeSession::SNodeSession(
      const llarp::RouterID& snodeRouter,
      std::shared_ptr<vpn::IPacketSink> sink,
      AbstractRouter* r,
      size_t numpaths,
      size_t hoplen,
      bool useRouterSNodeKey,
      EndpointBase* parent)
      : BaseSession{snodeRouter, std::move(sink), r, numpaths, hoplen, parent}
  {
    if (useRouterSNodeKey)
    {
      m_ExitIdentity = r->identity();
    }
  }

  std::string
  SNodeSession::Name() const
  {
    return "SNode::" + m_ExitRouter.ToString();
  }

  std::string
  ExitSession::Name() const
  {
    return "Exit::" + m_ExitRouter.ToString();
  }

  void
  SNodeSession::SendPacketToRemote(std::span<const byte_t> buf, service::ProtocolType t)
  {
    net::IPPacket pkt{buf};
    if (pkt.empty())
      return;
    pkt.ZeroAddresses();
    QueueUpstreamTraffic(std::move(pkt), llarp::routing::ExitPadSize, t);
  }

  void
  ExitSession::SendPacketToRemote(std::span<const byte_t> buf, service::ProtocolType t)
  {
    net::IPPacket pkt{buf};
    if (pkt.empty())
      return;

    pkt.ZeroSourceAddress();
    QueueUpstreamTraffic(std::move(pkt), llarp::routing::ExitPadSize, t);
  }

  std::shared_ptr<path::PathSet>
  BaseSession::GetSelf()
  {
    return shared_from_this();
  }

  std::weak_ptr<path::PathSet>
  BaseSession::GetWeak()
  {
    return weak_from_this();
  }

  bool
  BaseSession::ShouldBundleRC() const
  {
    return m_BundleRC;
  }

  path::PathRole
  BaseSession::GetRoles() const
  {
    return path::ePathRoleExit;
  }

  const llarp::RouterID
  BaseSession::Endpoint() const
  {
    return m_ExitRouter;
  }

  std::optional<PathID_t>
  BaseSession::CurrentPath() const
  {
    if (m_CurrentPath.IsZero())
      return std::nullopt;
    return m_CurrentPath;
  }

  bool
  BaseSession::ReadyWaiter::await_ready() const noexcept
  {
    return owner.IsReady();
  }

  BaseSession::ReadyWaiter
  BaseSession::WaitReady()
  {
    return ReadyWaiter{*this};
  }

  bool
  BaseSession::DownstreamPktSorter::operator()(
      const DownstreamPkt& left, const DownstreamPkt& right) const
  {
    return left.first > right.first;
  }

  ExitSession::ExitSession(
      const llarp::RouterID& snodeRouter,
      std::shared_ptr<vpn::IPacketSink> sink,
      AbstractRouter* r,
      size_t numpaths,
      size_t hoplen,
      EndpointBase* parent)
      : BaseSession{snodeRouter, std::move(sink), r, numpaths, hoplen, parent}
  {}

  void
  ExitSession::PopulateRequest(llarp::routing::ObtainExitMessage& msg) const
  {
    msg.X = 0;
    msg.E = 1;
  }

  void
  SNodeSession::PopulateRequest(llarp::routing::ObtainExitMessage& msg) const
  {
    msg.X = 0;
    msg.E = 0;
  }
}  // namespace llarp::exit
