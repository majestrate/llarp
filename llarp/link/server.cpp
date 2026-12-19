#include <llarp/util/alloc.h>
#include "server.hpp"
#include <llarp/ev/ev.hpp>
#include <llarp/ev/udp_handle.hpp>
#include <llarp/crypto/crypto.hpp>
#include <llarp/config/config.hpp>
#include <llarp/config/key_manager.hpp>
#include <memory>
#include <llarp/util/fs.hpp>
#include <utility>
#include <unordered_set>
#include <llarp/router/abstractrouter.hpp>
#include <oxenc/variant.h>
#include <algorithm>

static constexpr auto LINK_LAYER_TICK_INTERVAL = 100ms;

namespace llarp
{

  static auto logcat = log::Cat("link-layer");

  ILinkLayer::ILinkLayer(
      std::shared_ptr<KeyManager> keyManager,
      EventLoop_ptr evloop,
      ILinkEventHandler& events,
      runtime::Actor& worker)
      : m_Events(events)
      , m_Worker(worker)
      , m_RouterEncSecret(keyManager->encryptionKey)
      , m_SecretKey(keyManager->transportKey)
  {
    m_Pumper = evloop->make_waker();
    RunPumpLoop();
  }

  runtime::FireAndForget
  ILinkLayer::RunPumpLoop()
  {
    auto waker = m_Pumper;
    while (waker && co_await waker->Wait())
      Pump();
  }

  runtime::FireAndForget
  ILinkLayer::TriggerPump()
  {
    if (not m_Actor.running())
    {
      m_Pumper->Trigger();
      co_return;
    }
    if (m_PumpScheduled.exchange(true, std::memory_order_acq_rel))
      co_return;
    co_await m_Actor.defer();
    m_PumpScheduled.store(false, std::memory_order_release);
    Pump();
  }

  llarp_time_t
  ILinkLayer::Now() const
  {
    return m_Router->loop()->time_now();
  }

  runtime::Task<bool>
  ILinkLayer::HasSessionTo(RouterID id) const
  {
    co_await m_Actor.schedule();
    Lock_t l(m_AuthedLinksMutex);
    for (auto [itr, end] = m_AuthedLinks.equal_range(id); itr != end; ++itr)
    {
      if (itr->second && itr->second->IsEstablished())
        co_return true;
    }
    co_return false;
  }

  runtime::Task<std::optional<bool>>
  ILinkLayer::SessionIsClient(RouterID id) const
  {
    co_await m_Actor.schedule();
    Lock_t l(m_AuthedLinksMutex);
    auto itr = m_AuthedLinks.find(id);
    if (itr == m_AuthedLinks.end() or not itr->second)
      co_return std::nullopt;
    co_return not itr->second->IsRelay();
  }

  runtime::Task<size_t>
  ILinkLayer::NumberOfPendingSessions() const
  {
    co_await m_Actor.schedule();
    Lock_t lock(m_PendingMutex);
    co_return m_Pending.size();
  }

  std::shared_ptr<ILinkSession>
  ILinkLayer::FindSessionByPubkey(RouterID id)
  {
    Lock_t l(m_AuthedLinksMutex);
    auto itr = m_AuthedLinks.find(id);
    if (itr == m_AuthedLinks.end())
      return nullptr;
    return itr->second;
  }

  std::shared_ptr<ILinkSession>
  ILinkLayer::FindSessionByAddr(const SockAddr& addr)
  {
    {
      Lock_t l(m_AuthedLinksMutex);
      if (auto itr = m_AuthedAddrs.find(addr); itr != m_AuthedAddrs.end())
      {
        if (auto s_itr = m_AuthedLinks.find(itr->second); s_itr != m_AuthedLinks.end())
          return s_itr->second;
      }
    }
    {
      Lock_t l(m_PendingMutex);
      if (auto itr = m_Pending.find(addr); itr != m_Pending.end())
        return itr->second;
    }
    return nullptr;
  }

  runtime::Task<std::vector<PeerInfo>>
  ILinkLayer::GetSessions(bool randomize, bool isOutbound) const
  {
    co_await m_Actor.schedule();
    std::vector<PeerInfo> peers;
    Lock_t l(m_AuthedLinksMutex);
    if (m_AuthedLinks.empty())
      co_return peers;
    peers.reserve(m_AuthedLinks.size());
    const size_t sz = randint() % m_AuthedLinks.size();
    auto itr = m_AuthedLinks.begin();
    auto begin = itr;
    if (randomize)
    {
      std::advance(itr, sz);
      begin = itr;
    }
    auto push_session = [&peers, isOutbound](const std::shared_ptr<ILinkSession>& s) {
      if (not s)
        return;
      PeerInfo info;
      info.pubkey = s->GetPubKey();
      info.rc = s->GetRemoteRC();
      info.remoteAddr = s->GetRemoteEndpoint();
      info.established = s->IsEstablished();
      info.isRelay = info.rc.IsPublicRouter();
      info.isOutbound = isOutbound;
      peers.emplace_back(std::move(info));
    };
    while (itr != m_AuthedLinks.end())
    {
      push_session(itr->second);
      ++itr;
    }
    if (randomize)
    {
      itr = m_AuthedLinks.begin();
      while (itr != begin)
      {
        push_session(itr->second);
        ++itr;
      }
    }
    co_return peers;
  }

  void
  ILinkLayer::Bind(AbstractRouter* router, SockAddr bind_addr)
  {
    if (router->Net().IsLoopbackAddress(bind_addr.getIP()))
      throw std::runtime_error{"cannot udp bind socket on loopback"};
    m_ourAddr = bind_addr;
    m_Router = router;
    m_udp = m_Router->loop()->make_udp();

    if (const auto& conf = m_Router->GetConfig(); conf and conf->network.m_RecvBufferSize > 0)
      m_udp->set_recv_buffer_size(conf->network.m_RecvBufferSize);

    if (m_udp->listen(m_ourAddr))
    {
      RunUDPRecvLoop();
      return;
    }

    throw std::runtime_error{
        fmt::format("failed to listen {} udp socket on {}", Name(), m_ourAddr)};
  }

  runtime::FireAndForget
  ILinkLayer::RunUDPRecvLoop()
  {
    auto udp = m_udp;
    while (udp)
    {
      auto batch = co_await udp->recv();
      if (batch.empty())
        co_return;
      RecvBatch_t packets;
      packets.reserve(batch.size());
      for (auto& [from, buf] : batch)
      {
        ILinkSession::Packet_t pkt;
        pkt.resize(buf.sz);
        std::copy_n(buf.buf.get(), buf.sz, pkt.data());
        packets.emplace_back(from, std::move(pkt));
      }
      EnqueueRecv(std::move(packets));
    }
  }

  runtime::FireAndForget
  ILinkLayer::Pump()
  {
    co_await m_Actor.schedule();
    std::unordered_set<RouterID> closedSessions;
    std::vector<std::shared_ptr<ILinkSession>> closedAuthed;
    std::vector<std::shared_ptr<ILinkSession>> closedPending;
    auto _now = Now();
    {
      Lock_t l(m_AuthedLinksMutex);
      auto itr = m_AuthedLinks.begin();
      while (itr != m_AuthedLinks.end())
      {
        if (not itr->second->TimedOut(_now))
        {
          itr->second->Pump();
          ++itr;
        }
        else
        {
          llarp::LogInfo("session to ", RouterID(itr->second->GetPubKey()), " timed out");
          closedSessions.emplace(itr->first);
          UnmapAddr(itr->second->GetRemoteEndpoint());
          closedAuthed.emplace_back(std::move(itr->second));
          itr = m_AuthedLinks.erase(itr);
        }
      }
    }
    for (auto& s : closedAuthed)
      s->Close();
    {
      Lock_t l(m_PendingMutex);

      auto itr = m_Pending.begin();
      while (itr != m_Pending.end())
      {
        if (not itr->second->TimedOut(_now))
        {
          itr->second->Pump();
          ++itr;
        }
        else
        {
          LogInfo("pending session at ", itr->first, " timed out");
          UnmapAddr(itr->second->GetRemoteEndpoint());
          // defer call so we can acquire mutexes later
          closedPending.emplace_back(std::move(itr->second));
          itr = m_Pending.erase(itr);
        }
      }
    }
    {
      Lock_t l(m_AuthedLinksMutex);
      for (const auto& r : closedSessions)
      {
        if (m_AuthedLinks.count(r) == 0)
        {
          m_Events.OnSessionClosed(r);
        }
      }
    }
    for (const auto& pending : closedPending)
    {
      if (pending->IsInbound())
      {
        pending->Close();
        pending->Pump();
      }
      else
        m_Events.OnConnectionTimedOut(pending);
    }
  }

  void
  ILinkLayer::UnmapAddr(const SockAddr& addr)
  {
    m_AuthedAddrs.erase(addr);
  }

  bool
  ILinkLayer::MapAddr(const RouterID& pk, ILinkSession* s)
  {
    std::vector<std::shared_ptr<ILinkSession>> replaced;
    const auto addr = s->GetRemoteEndpoint();
    {
      Lock_t l_authed(m_AuthedLinksMutex);
      Lock_t l_pending(m_PendingMutex);
      auto itr = m_Pending.find(addr);
      if (itr == m_Pending.end())
        return false;
      if (m_AuthedLinks.count(pk))
      {
        LogWarn("replacing existing session for ", pk, " with new session from ", addr);
        for (auto [old_itr, old_end] = m_AuthedLinks.equal_range(pk); old_itr != old_end;)
        {
          if (old_itr->second.get() != s)
          {
            UnmapAddr(old_itr->second->GetRemoteEndpoint());
            replaced.emplace_back(std::move(old_itr->second));
          }
          old_itr = m_AuthedLinks.erase(old_itr);
        }
      }
      m_AuthedAddrs.emplace(addr, pk);
      m_AuthedLinks.emplace(pk, itr->second);
      m_Pending.erase(itr);
    }
    for (auto& old : replaced)
    {
      const bool same_addr = old->GetRemoteEndpoint() == addr;
      old->Close();
      if (same_addr)
      {
        Lock_t l_authed(m_AuthedLinksMutex);
        m_AuthedAddrs.emplace(addr, pk);
      }
    }
    m_Router->TriggerPump();
    return true;
  }

  bool
  ILinkLayer::PickAddress(const RouterContact& rc, llarp::AddressInfo& picked) const
  {
    auto OurDialect = Name();
    for (const auto& addr : rc.addrs)
    {
      if (addr.dialect == OurDialect)
      {
        picked = addr;
        return true;
      }
    }
    return false;
  }

  runtime::Task<bool>
  ILinkLayer::TryEstablishTo(RouterContact rc)
  {
    co_await m_Actor.schedule();
    {
      Lock_t l(m_AuthedLinksMutex);
      for (auto [itr, end] = m_AuthedLinks.equal_range(rc.pubkey); itr != end; ++itr)
      {
        if (itr->second && itr->second->IsEstablished())
        {
          LogWarn("Too many links to ", RouterID{rc.pubkey}, ", not establishing another one");
          co_return false;
        }
      }
    }
    llarp::AddressInfo to;
    if (not PickAddress(rc, to))
    {
      LogWarn("router ", RouterID{rc.pubkey}, " has no acceptable inbound addresses");
      co_return false;
    }
    const SockAddr address{to};
    {
      Lock_t l(m_PendingMutex);
      if (m_Pending.count(address))
      {
        LogWarn(
            "Too many pending connections to ",
            address,
            " while establishing to ",
            RouterID{rc.pubkey},
            ", not establishing another");
        co_return false;
      }
    }
    std::shared_ptr<ILinkSession> s = NewOutboundSession(rc, to);
    m_Events.OnBeforeConnect(std::move(rc));
    if (not PutSession(s))
    {
      co_return false;
    }
    s->Start();
    co_return true;
  }

  bool
  ILinkLayer::RecvWaiter::await_suspend(std::coroutine_handle<> h)
  {
    handle = h;
    owner->m_RecvWaiter.store(this, std::memory_order_release);
    if (not owner->m_RecvQueue.empty() or not owner->m_RecvQueue.enabled())
    {
      RecvWaiter* expected = this;
      if (owner->m_RecvWaiter.compare_exchange_strong(expected, nullptr, std::memory_order_acq_rel))
        return false;
    }
    return true;
  }

  void
  ILinkLayer::EnqueueRecv(RecvBatch_t batch)
  {
    if (batch.empty())
      return;
    if (m_RecvQueue.tryPushBack(std::move(batch)) != thread::QueueReturn::Success)
      return;
    if (auto* w = m_RecvWaiter.exchange(nullptr, std::memory_order_acq_rel))
      m_Actor.post(w->handle);
  }

  runtime::Task<ILinkLayer::RecvBatch_t>
  ILinkLayer::RecvFrom()
  {
    co_await m_Actor.schedule();
    while (true)
    {
      if (auto maybe = m_RecvQueue.tryPopFront())
        co_return std::move(*maybe);
      if (not m_RecvQueue.enabled())
        co_return RecvBatch_t{};
      co_await RecvWaiter{this};
    }
  }

  bool
  ILinkLayer::Start()
  {
    m_Actor.start(std::string{"llarp-"} + std::string{Name()});
    RunRecvLoop();
    m_TickRepeater = m_Router->loop()->make_repeater();
    m_TickRepeater->start(LINK_LAYER_TICK_INTERVAL);
    RunTickLoop();
    return true;
  }

  runtime::FireAndForget
  ILinkLayer::RunTickLoop()
  {
    auto repeater = m_TickRepeater;
    while (repeater && co_await repeater->Wait())
      Tick(Now());
  }

  runtime::FireAndForget
  ILinkLayer::Tick(llarp_time_t now)
  {
    co_await m_Actor.schedule();
    log::debug(logcat, "link layer tick at {}", now);
    {
      Lock_t l(m_AuthedLinksMutex);
      for (const auto& [routerid, link] : m_AuthedLinks)
        link->Tick(now);
    }

    {
      Lock_t l(m_PendingMutex);
      for (const auto& [addr, link] : m_Pending)
        link->Tick(now);
    }

    {
      // decay recently closed list
      auto itr = m_RecentlyClosed.begin();
      while (itr != m_RecentlyClosed.end())
      {
        if (itr->second >= now)
          itr = m_RecentlyClosed.erase(itr);
        else
          ++itr;
      }
    }
  }

  runtime::FireAndForget
  ILinkLayer::CloseAllSessions()
  {
    co_await m_Actor.schedule();
    if (m_TickRepeater)
    {
      m_TickRepeater->stop();
      m_TickRepeater.reset();
    }
    if (m_Pumper)
      m_Pumper->Stop();
    {
      Lock_t l(m_AuthedLinksMutex);
      for (const auto& [router, link] : m_AuthedLinks)
        link->Close();
    }
    {
      Lock_t l(m_PendingMutex);
      for (const auto& [addr, link] : m_Pending)
        link->Close();
    }
  }

  runtime::FireAndForget
  ILinkLayer::CloseAllAuthedSessions()
  {
    co_await m_Actor.schedule();
    std::unordered_set<RouterID> remotes;
    {
      Lock_t l(m_AuthedLinksMutex);
      for (const auto& [router, link] : m_AuthedLinks)
        remotes.emplace(router);
    }
    for (const auto& remote : remotes)
      CloseSessionTo(remote);
  }

  runtime::FireAndForget
  ILinkLayer::RenegotiateAllSessions()
  {
    co_await m_Actor.schedule();
    std::vector<std::shared_ptr<ILinkSession>> sessions;
    {
      Lock_t l(m_AuthedLinksMutex);
      for (const auto& [router, link] : m_AuthedLinks)
        sessions.emplace_back(link);
    }
    for (const auto& s : sessions)
    {
      if (s->RenegotiateSession())
        LogInfo("renegotiated session");
      else
        LogWarn("failed to renegotiate session");
    }
  }

  void
  ILinkLayer::Stop()
  {
    m_RecvQueue.disable();
    if (auto* w = m_RecvWaiter.exchange(nullptr, std::memory_order_acq_rel))
    {
      if (m_Actor.running())
        m_Actor.post(w->handle);
    }
    CloseAllSessions();
    m_Actor.stop();
  }

  runtime::FireAndForget
  ILinkLayer::CloseSessionTo(RouterID remote)
  {
    co_await m_Actor.schedule();
    static constexpr auto CloseGraceWindow = 500ms;
    const auto now = Now();
    {
      Lock_t l(m_AuthedLinksMutex);
      RouterID r = remote;
      llarp::LogInfo("Closing all to ", r);
      for (auto [itr, end] = m_AuthedLinks.equal_range(r); itr != end;)
      {
        itr->second->Close();
        m_RecentlyClosed.emplace(itr->second->GetRemoteEndpoint(), now + CloseGraceWindow);
        itr = m_AuthedLinks.erase(itr);
      }
    }
    m_Events.OnSessionClosed(remote);
  }

  runtime::FireAndForget
  ILinkLayer::KeepAliveSessionTo(RouterID remote)
  {
    co_await m_Actor.schedule();
    Lock_t l(m_AuthedLinksMutex);
    for (auto [itr, end] = m_AuthedLinks.equal_range(remote); itr != end; ++itr)
    {
      if (itr->second->ShouldPing())
      {
        LogDebug("keepalive to ", remote);
        itr->second->SendKeepAlive();
      }
    }
  }

  runtime::Task<void>
  ILinkLayer::SendTo_LL(const SockAddr& to, std::span<const byte_t> pkt)
  {
    if (not co_await m_udp->send(to, pkt))
      LogError("could not send udp packet to ", to);
  }

  runtime::Task<void>
  ILinkLayer::SendManyTo_LL(const SockAddr& to, std::span<const std::span<const byte_t>> pkts)
  {
    if (not co_await m_udp->SendMMsg(to, pkts))
      LogError("could not send udp packets to ", to);
  }

  runtime::Task<ILinkSession::DeliveryStatus>
  ILinkLayer::SendTo(RouterID remote, ILinkSession::Message_t pkt, uint16_t priority)
  {
    co_await m_Actor.schedule();
    std::shared_ptr<ILinkSession> s;
    {
      Lock_t l(m_AuthedLinksMutex);
      // pick lowest backlog session
      size_t min = std::numeric_limits<size_t>::max();

      for (auto [itr, end] = m_AuthedLinks.equal_range(remote); itr != end; ++itr)
      {
        if (not itr->second || not itr->second->IsEstablished())
          continue;
        if (const auto backlog = itr->second->SendQueueBacklog(); backlog < min)
        {
          s = itr->second;
          min = backlog;
        }
      }
    }
    if (not s)
      co_return ILinkSession::DeliveryStatus::eDeliveryDropped;

    co_return co_await s->SendMessageBuffer(std::move(pkt), priority);
  }

  bool
  ILinkLayer::GetOurAddressInfo(llarp::AddressInfo& addr) const
  {
    addr.fromSockAddr(m_ourAddr);
    addr.dialect = Name();
    addr.pubkey = TransportPubKey();
    addr.rank = Rank();
    return true;
  }

  const byte_t*
  ILinkLayer::TransportPubKey() const
  {
    return llarp::seckey_topublic(TransportSecretKey());
  }

  const SecretKey&
  ILinkLayer::TransportSecretKey() const
  {
    return m_SecretKey;
  }

  bool
  ILinkLayer::PutSession(const std::shared_ptr<ILinkSession>& s)
  {
    Lock_t lock(m_PendingMutex);
    const auto address = s->GetRemoteEndpoint();
    if (m_Pending.count(address))
      return false;
    m_Pending.emplace(address, s);
    return true;
  }

  std::optional<int>
  ILinkLayer::GetUDPFD() const
  {
    return m_udp->file_descriptor();
  }

}  // namespace llarp
