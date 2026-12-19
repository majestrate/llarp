#include <llarp/util/alloc.h>
#include "session.hpp"

#include <llarp/crypto/crypto.hpp>
#include <llarp/nodedb.hpp>
#include <llarp/path/path_context.hpp>
#include <llarp/path/path.hpp>
#include <llarp/router/abstractrouter.hpp>
#include <utility>

namespace llarp::exit
{
  BaseSession::BaseSession(
      const llarp::RouterID& routerId,
      std::shared_ptr<vpn::IPacketSink> sink,
      AbstractRouter* r,
      size_t numpaths,
      size_t hoplen,
      EndpointBase* parent)
      : llarp::path::Builder{r, numpaths, hoplen}
      , m_ExitRouter{routerId}
      , m_PacketSink{std::move(sink)}
      , m_Counter{0}
      , m_LastUse{r->Now()}
      , m_BundleRC{false}
      , m_Parent{parent}
  {
    CryptoManager::instance()->identity_keygen(m_ExitIdentity);
  }

  BaseSession::~BaseSession() = default;

  void
  BaseSession::HandlePathDied(path::Path_ptr p)
  {
    p->Rebuild();
  }

  bool
  BaseSession::LoadIdentityFromFile(const char* fname)
  {
    return m_ExitIdentity.LoadFromFile(fs::path{fname});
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
      if (auto maybe = m_router->nodedb()->Get(m_ExitRouter))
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
    [](path::Path_ptr path,
       routing::ObtainExitMessage req,
       BaseSession_ptr self) -> runtime::FireAndForget {
      co_await path->owningActor().schedule();
      req.S = path->NextSeqNo();
      if (!req.Sign(self->m_ExitIdentity))
      {
        llarp::LogError("Failed to sign exit request");
        co_return;
      }
      llarp::LogInfo("asking ", self->m_ExitRouter, " for exit");
      auto backoff = co_await path->ObtainExit(std::move(req), self->m_router);
      if (not backoff)
      {
        llarp::LogError("failed to send exit request");
        co_return;
      }
      if (auto* actor = self->BuilderActor())
        co_await actor->schedule();
      self->HandleGotExit(path, *backoff);
    }(p, std::move(obtain), self_ptr);
  }

  void
  BaseSession::ReadyWaiter::await_suspend(std::coroutine_handle<> h)
  {
    handle = h;
    owner->m_PendingWaiters.push_back(this);
  }

  BaseSession_ptr
  BaseSession::ReadyWaiter::await_resume()
  {
    if (not session and owner->IsReady())
      return owner->shared_from_this();
    return std::move(session);
  }

  bool
  BaseSession::HandleGotExit(llarp::path::Path_ptr p, llarp_time_t b)
  {
    if (b == 0s)
    {
      llarp::LogInfo("obtained an exit via ", p->Endpoint());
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
    auto self = success ? shared_from_this() : nullptr;
    for (auto* w : waiters)
    {
      w->session = self;
      w->handle.resume();
    }
  }

  void
  BaseSession::ResetInternalState()
  {
    auto sendExitClose = [&](const llarp::path::Path_ptr p) {
      const static auto roles = llarp::path::ePathRoleExit | llarp::path::ePathRoleSVC;
      if (p->SupportsAnyRoles(roles))
      {
        llarp::LogInfo(p->Name(), " closing exit path");
        routing::CloseExitMessage msg;
        if (msg.Sign(m_ExitIdentity))
        {
          [](path::Path_ptr path,
             runtime::Task<bool> sendTask,
             llarp::path::PathRole clearRoles) -> runtime::FireAndForget {
            if (co_await std::move(sendTask))
              path->ClearRoles(clearRoles);
            else
              llarp::LogWarn(path->Name(), " failed to send exit close message");
          }(p, p->SendExitClose(msg, m_router), roles);
        }
        else
          llarp::LogWarn(p->Name(), " failed to send exit close message");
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
        LogInfo(p->Name(), " closing exit path");
        routing::CloseExitMessage msg;
        if (msg.Sign(m_ExitIdentity))
        {
          [](path::Path_ptr path, runtime::Task<bool> sendTask) -> runtime::FireAndForget {
            if (not co_await std::move(sendTask))
              LogWarn(path->Name(), " failed to send exit close message");
          }(p, p->SendExitClose(msg, m_router));
        }
        else
          LogWarn(p->Name(), " failed to send exit close message");
      }
    };
    ForEachPath(sendExitClose);
    m_router->pathContext().RemovePathSet(shared_from_this());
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
      m_LastUse = m_router->Now();
      m_Downstream.emplace(counter, pkt);
      return true;
    }
    return false;
  }

  bool
  BaseSession::HandlePathDataDrop(llarp::path::Path_ptr p, const PathID_t& path, uint64_t s)
  {
    llarp::LogError("dropped traffic on exit ", m_ExitRouter, " S=", s, " P=", path);
    p->EnterState(path::ePathIgnore, m_router->Now());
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

  runtime::FireAndForget
  BaseSession::LookupAndConnectExit()
  {
    auto self = shared_from_this();
    auto results = co_await m_router->LookupRouter(m_ExitRouter);
    co_await m_router->logicActor().schedule();
    if (not results.empty())
      m_router->TryConnectAsync(results[0], 5);
  }

  bool
  BaseSession::FlushUpstream()
  {
    auto now = m_router->Now();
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
        [](path::Path_ptr p,
           std::vector<routing::TransferTrafficMessage> msgs,
           AbstractRouter* router) -> runtime::FireAndForget {
          co_await p->owningActor().schedule();
          for (auto& msg : msgs)
          {
            msg.S = p->NextSeqNo();
            co_await p->SendRoutingMessage(msg, router);
          }
        }(std::move(path), std::move(batch), m_router);
      }
    }
    else
    {
      if (m_Upstream.size())
        llarp::LogWarn("no path for exit session");
      // discard upstream
      for (auto& [i, queue] : m_Upstream)
        queue.clear();
      m_Upstream.clear();
      if (numHops == 1)
      {
        auto r = m_router;
        if (const auto maybe = r->nodedb()->Get(m_ExitRouter); maybe.has_value())
          r->TryConnectAsync(*maybe, 5);
        else
          LookupAndConnectExit();
      }
      else if (UrgentBuild(now))
        BuildOneAlignedTo(m_ExitRouter);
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
    [](std::shared_ptr<vpn::IPacketSink> sink,
       std::vector<net::IPPacket> pkts) -> runtime::FireAndForget {
      std::vector<std::span<const byte_t>> spans;
      spans.reserve(pkts.size());
      for (const auto& pkt : pkts)
        spans.push_back(pkt.ConstBuffer());
      co_await sink->WritePackets(spans);
    }(m_PacketSink, std::move(packets));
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
}  // namespace llarp::exit
