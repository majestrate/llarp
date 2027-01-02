#include <llarp/util/alloc.h>
#include <llarp/link/server.hpp>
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
#include <llarp/runtime/completion_promise.hpp>
#include <llarp/encoding/variant.hpp>
#include <algorithm>

static constexpr auto LINK_LAYER_TICK_INTERVAL = 100ms;

namespace llarp
{
  static auto logcat = log::Cat("link-layer");

  namespace
  {
    runtime::Task<bool>
    TryScheduleOnActor(runtime::Actor& actor)
    {
      if (actor.on_actor())
        co_return actor.running();
      if (not actor.running())
        co_return false;
      try
      {
        co_return co_await actor.invoke([] { return true; });
      }
      catch (const runtime::ActorNotRunning&)
      {
        co_return false;
      }
    }
  }  // namespace

  ILinkLayer::ILinkLayer(
      std::shared_ptr<KeyManager> keyManager,
      EventLoop_ptr evloop,
      ILinkEventHandler& events,
      runtime::Actor& worker)
      : m_Loop(std::move(evloop))
      , m_Events(events)
      , m_Worker(worker)
      , m_RouterEncSecret(keyManager->encryptionKey)
      , m_SecretKey(keyManager->transportKey)
  {}

  void
  ILinkLayer::TriggerPump()
  {
    if (not m_Actor.running())
      return;
    m_PumpDirty.store(true, std::memory_order_seq_cst);
    const bool need_defer = m_Actor.on_actor();
    m_Actor.dispatch_once(
        m_PumpScheduled, [this, need_defer] { return RunScheduledPump(need_defer); });
  }

  runtime::Task<void>
  ILinkLayer::RunScheduledPump(bool need_defer)
  {
    if (need_defer and not co_await m_Actor.defer())
    {
      m_PumpScheduled.store(false, std::memory_order_seq_cst);
      co_return;
    }
    while (m_PumpDirty.exchange(false, std::memory_order_seq_cst))
    {
      if (not m_Actor.running())
        break;
      co_await Pump();
      if (not m_Actor.on_actor() and not co_await TryScheduleOnActor(m_Actor))
        break;
    }
    m_PumpScheduled.store(false, std::memory_order_seq_cst);
    if (m_PumpDirty.load(std::memory_order_seq_cst) and m_Actor.running()
        and not m_PumpScheduled.exchange(true, std::memory_order_seq_cst))
    {
      m_Actor.dispatch([this] { return RunScheduledPump(true); });
    }
  }

  llarp_time_t
  ILinkLayer::Now() const
  {
    return m_Router->loop()->time_now();
  }

  runtime::Task<bool>
  ILinkLayer::HasSessionTo(RouterID id) const
  {
    co_return co_await m_Actor.invoke([this, id] {
      Lock_t l(m_AuthedLinksMutex);
      for (auto [itr, end] = m_AuthedLinks.equal_range(id); itr != end; ++itr)
      {
        if (itr->second && itr->second->IsEstablished())
          return true;
      }
      return false;
    });
  }

  runtime::Task<std::optional<bool>>
  ILinkLayer::SessionIsClient(RouterID id) const
  {
    co_return co_await m_Actor.invoke([this, id]() -> std::optional<bool> {
      Lock_t l(m_AuthedLinksMutex);
      auto itr = m_AuthedLinks.find(id);
      if (itr == m_AuthedLinks.end() or not itr->second)
        return std::nullopt;
      return not itr->second->IsRelay();
    });
  }

  runtime::Task<ILinkLayer::SessionLookup>
  ILinkLayer::LookupSession(RouterID id) const
  {
    co_return co_await m_Actor.invoke([this, id] {
      Lock_t l(m_AuthedLinksMutex);
      SessionLookup res{};
      for (auto [itr, end] = m_AuthedLinks.equal_range(id); itr != end; ++itr)
      {
        if (not itr->second)
          continue;
        if (not res.is_client.has_value())
          res.is_client = not itr->second->IsRelay();
        if (itr->second->IsEstablished())
        {
          res.has_session = true;
          res.sessions.emplace_back(itr->second);
        }
      }
      return res;
    });
  }

  runtime::Task<size_t>
  ILinkLayer::NumberOfPendingSessions() const
  {
    co_return co_await m_Actor.invoke([this] {
      Lock_t lock(m_PendingMutex);
      return m_Pending.size();
    });
  }

  std::shared_ptr<ILinkSession>
  ILinkLayer::FindSessionByPubkey(const RouterID& id)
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
    co_return co_await m_Actor.invoke([this, randomize, isOutbound] {
      std::vector<PeerInfo> peers;
      Lock_t l(m_AuthedLinksMutex);
      if (m_AuthedLinks.empty())
        return peers;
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
      return peers;
    });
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

    const bool direct_recv = m_udp->set_direct_recv_callback(
        [this](RecvBatch_t batch) { EnqueueRecv(std::move(batch)); });

    if (m_udp->listen(m_ourAddr))
    {
      if (not direct_recv)
        m_Loop->spawn(RunUDPRecvLoop());
      return;
    }

    throw std::runtime_error{
        fmt::format("failed to listen {} udp socket on {}", Name(), m_ourAddr)};
  }

  runtime::Task<void>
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

  runtime::Task<void>
  ILinkLayer::Pump()
  {
    co_await m_Actor.invoke([this]() -> runtime::Task<void> {
      std::unordered_set<RouterID> closedSessions;
      std::vector<std::shared_ptr<ILinkSession>> activeAuthed;
      std::vector<std::shared_ptr<ILinkSession>> closedAuthed;
      std::vector<std::shared_ptr<ILinkSession>> activePending;
      std::vector<std::shared_ptr<ILinkSession>> closedPending;
      auto _now = Now();
      {
        Lock_t l(m_AuthedLinksMutex);
        auto itr = m_AuthedLinks.begin();
        while (itr != m_AuthedLinks.end())
        {
          if (not itr->second->TimedOut(_now))
          {
            activeAuthed.emplace_back(itr->second);
            ++itr;
          }
          else
          {
            log::info(logcat, "session to {} timed out", RouterID(itr->second->GetPubKey()));
            closedSessions.emplace(itr->first);
            UnmapAddr(itr->second->GetRemoteEndpoint(), itr->first);
            closedAuthed.emplace_back(std::move(itr->second));
            itr = m_AuthedLinks.erase(itr);
          }
        }
      }
      for (auto& s : activeAuthed)
      {
        co_await s->Pump();
        if (not co_await TryScheduleOnActor(m_Actor))
          co_return;
      }
      for (auto& s : closedAuthed)
      {
        co_await s->Close();
        if (not co_await TryScheduleOnActor(m_Actor))
          co_return;
      }
      {
        Lock_t l(m_PendingMutex);

        auto itr = m_Pending.begin();
        while (itr != m_Pending.end())
        {
          if (not itr->second->TimedOut(_now))
          {
            activePending.emplace_back(itr->second);
            ++itr;
          }
          else
          {
            log::info(logcat, "pending session at {} timed out", itr->first);
            // Do not unmap authed addrs here: a timed-out pending session must not
            // clobber an established session mapped to the same SockAddr.
            // defer call so we can acquire mutexes later
            closedPending.emplace_back(std::move(itr->second));
            itr = m_Pending.erase(itr);
          }
        }
      }
      for (auto& s : activePending)
      {
        co_await s->Pump();
        if (not co_await TryScheduleOnActor(m_Actor))
          co_return;
      }
      std::vector<RouterID> notifyClosed;
      {
        Lock_t l(m_AuthedLinksMutex);
        for (const auto& r : closedSessions)
        {
          if (m_AuthedLinks.count(r) == 0)
            notifyClosed.emplace_back(r);
        }
      }
      for (const auto& r : notifyClosed)
      {
        co_await m_Events.OnSessionClosed(r);
        if (not co_await TryScheduleOnActor(m_Actor))
          co_return;
      }
      for (const auto& pending : closedPending)
      {
        if (pending->IsInbound())
        {
          co_await pending->Close();
          if (not co_await TryScheduleOnActor(m_Actor))
            co_return;
          co_await pending->Pump();
          if (not co_await TryScheduleOnActor(m_Actor))
            co_return;
        }
        else
        {
          co_await m_Events.OnConnectionTimedOut(pending);
          if (not co_await TryScheduleOnActor(m_Actor))
            co_return;
          co_await pending->Close();
          if (not co_await TryScheduleOnActor(m_Actor))
            co_return;
        }
      }
    });
  }

  void
  ILinkLayer::UnmapAddr(const SockAddr& addr)
  {
    m_AuthedAddrs.erase(addr);
  }

  void
  ILinkLayer::UnmapAddr(const SockAddr& addr, const RouterID& expected)
  {
    Lock_t l(m_AuthedLinksMutex);
    if (auto itr = m_AuthedAddrs.find(addr); itr != m_AuthedAddrs.end() and itr->second == expected)
      m_AuthedAddrs.erase(itr);
  }

  runtime::Task<bool>
  ILinkLayer::MapAddr(RouterID pk, ILinkSession* s)
  {
    co_return co_await m_Actor.invoke([this, pk, s]() -> runtime::Task<bool> {
      std::vector<std::shared_ptr<ILinkSession>> replaced;
      const auto addr = s->GetRemoteEndpoint();
      {
        Lock_t l_authed(m_AuthedLinksMutex);
        Lock_t l_pending(m_PendingMutex);
        auto itr = m_Pending.find(addr);
        if (itr == m_Pending.end())
          co_return false;
        if (m_AuthedLinks.count(pk))
        {
          log::warning(
              logcat, "replacing existing session for {} with new session from {}", pk, addr);
          for (auto [old_itr, old_end] = m_AuthedLinks.equal_range(pk); old_itr != old_end;)
          {
            if (old_itr->second.get() != s)
            {
              const auto old_addr = old_itr->second->GetRemoteEndpoint();
              if (auto a_itr = m_AuthedAddrs.find(old_addr);
                  a_itr != m_AuthedAddrs.end() and a_itr->second == pk)
                m_AuthedAddrs.erase(a_itr);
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
        co_await old->Close();
        if (not co_await TryScheduleOnActor(m_Actor))
          co_return false;
        if (same_addr)
        {
          Lock_t l_authed(m_AuthedLinksMutex);
          m_AuthedAddrs.emplace(addr, pk);
        }
      }
      m_Router->TriggerPump();
      co_return true;
    });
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
    co_return co_await m_Actor.invoke([this, rc = std::move(rc)]() mutable -> runtime::Task<bool> {
      {
        Lock_t l(m_AuthedLinksMutex);
        for (auto [itr, end] = m_AuthedLinks.equal_range(rc.pubkey); itr != end; ++itr)
        {
          if (itr->second && itr->second->IsEstablished())
          {
            log::warning(
                logcat, "Too many links to {}, not establishing another one", RouterID{rc.pubkey});
            co_return false;
          }
        }
      }
      llarp::AddressInfo to;
      if (not PickAddress(rc, to))
      {
        log::warning(logcat, "router {} has no acceptable inbound addresses", RouterID{rc.pubkey});
        co_return false;
      }
      const SockAddr address{to};
      {
        Lock_t l(m_PendingMutex);
        if (m_Pending.count(address))
        {
          log::warning(
              logcat,
              "Too many pending connections to {} while establishing to {}, not establishing "
              "another",
              address,
              RouterID{rc.pubkey});
          co_return false;
        }
      }
      std::shared_ptr<ILinkSession> s = NewOutboundSession(rc, to);
      co_await m_Events.OnBeforeConnect(std::move(rc));
      if (not co_await TryScheduleOnActor(m_Actor))
        co_return false;
      if (not PutSession(s))
      {
        co_return false;
      }
      co_await s->Start();
      co_return true;
    });
  }

  bool
  ILinkLayer::RecvWaiter::await_suspend(std::coroutine_handle<> h)
  {
    handle = h;
    owner.m_RecvWaiter.store(this, std::memory_order_seq_cst);
    if (not owner.m_RecvQueue.empty() or not owner.m_RecvQueue.enabled())
    {
      RecvWaiter* expected = this;
      if (owner.m_RecvWaiter.compare_exchange_strong(expected, nullptr, std::memory_order_seq_cst))
        return false;
    }
    return true;
  }

  void
  ILinkLayer::EnqueueRecv(RecvBatch_t batch)
  {
    if (batch.empty())
      return;
    const size_t batch_size = batch.size();
    if (m_RecvQueue.tryPushBack(std::move(batch)) != thread::QueueReturn::Success)
    {
      auto dropped = m_RecvQueueDrops.fetch_add(1, std::memory_order_relaxed) + 1;
      if (dropped == 1 or (dropped % 100) == 0)
        log::warning(
            logcat,
            "link recv queue full, dropped batch of {} packets (total dropped batches={})",
            batch_size,
            dropped);
      return;
    }
    if (auto* w = m_RecvWaiter.exchange(nullptr, std::memory_order_seq_cst); w and w->handle)
    {
      if (m_Actor.running())
      {
        try
        {
          const bool need_defer = m_Actor.on_actor();
          m_Actor.dispatch([&actor = m_Actor, need_defer, h = w->handle]() -> runtime::Task<void> {
            if (need_defer)
            {
              try
              {
                if (not co_await actor.defer())
                  co_return;
              }
              catch (const runtime::ActorNotRunning&)
              {
                co_return;
              }
            }
            h.resume();
          });
        }
        catch (const std::runtime_error& e)
        {
          log::debug(logcat, "link actor stopped before waking recv waiter: {}", e.what());
        }
      }
    }
  }

  runtime::Task<ILinkLayer::RecvBatch_t>
  ILinkLayer::RecvFrom()
  {
    co_return co_await m_Actor.invoke([this]() -> runtime::Task<RecvBatch_t> {
      while (true)
      {
        if (auto maybe = m_RecvQueue.tryPopFront())
          co_return std::move(*maybe);
        if (not m_RecvQueue.enabled())
          co_return RecvBatch_t{};
        co_await RecvWaiter{.owner = *this};
      }
    });
  }

  bool
  ILinkLayer::Start()
  {
    m_Actor.start(std::string{"llarp-"} + std::string{Name()});
    m_Actor.dispatch([this] { return RunRecvLoop(); });
    m_TickRepeater = m_Router->loop()->make_repeater();
    m_TickRepeater->start(LINK_LAYER_TICK_INTERVAL);
    m_Loop->spawn(RunTickLoop());
    return true;
  }

  runtime::Task<void>
  ILinkLayer::RunTickLoop()
  {
    auto repeater = m_TickRepeater;
    while (repeater && co_await repeater->Wait())
    {
      if (not m_Actor.running())
        co_return;
      try
      {
        co_await Tick(Now());
      }
      catch (const runtime::ActorNotRunning&)
      {
        co_return;
      }
      if (not m_Loop->running() or not m_Actor.running())
        co_return;
      co_await m_Loop->schedule();
      if (not m_Loop->inEventLoop() or not m_Loop->running() or not m_Actor.running())
        co_return;
    }
  }

  runtime::Task<void>
  ILinkLayer::Tick(llarp_time_t now)
  {
    co_await m_Actor.invoke([this, now]() -> runtime::Task<void> {
      log::debug(logcat, "link layer tick at {}", now);
      std::vector<std::shared_ptr<ILinkSession>> sessions;
      {
        Lock_t l(m_AuthedLinksMutex);
        sessions.reserve(m_AuthedLinks.size());
        for (const auto& [routerid, link] : m_AuthedLinks)
          sessions.emplace_back(link);
      }

      {
        Lock_t l(m_PendingMutex);
        for (const auto& [addr, link] : m_Pending)
          sessions.emplace_back(link);
      }

      for (auto& link : sessions)
      {
        co_await link->Tick(now);
        if (not co_await TryScheduleOnActor(m_Actor))
          co_return;
      }

      {
        // decay recently closed list
        auto itr = m_RecentlyClosed.begin();
        while (itr != m_RecentlyClosed.end())
        {
          if (now >= itr->second)
            itr = m_RecentlyClosed.erase(itr);
          else
            ++itr;
        }
      }
    });
  }

  runtime::Task<void>
  ILinkLayer::CloseAllSessions()
  {
    co_await m_Actor.invoke([this]() -> runtime::Task<void> {
      if (m_TickRepeater)
      {
        m_TickRepeater->stop();
        m_TickRepeater.reset();
      }
      std::vector<std::shared_ptr<ILinkSession>> sessions;
      {
        Lock_t l(m_AuthedLinksMutex);
        for (const auto& [router, link] : m_AuthedLinks)
          sessions.emplace_back(link);
      }
      {
        Lock_t l(m_PendingMutex);
        for (const auto& [addr, link] : m_Pending)
          sessions.emplace_back(link);
      }
      for (auto& link : sessions)
      {
        co_await link->Close();
        if (not co_await TryScheduleOnActor(m_Actor))
          co_return;
      }
    });
  }

  runtime::Task<void>
  ILinkLayer::CloseAllAuthedSessions()
  {
    auto remotes = co_await m_Actor.invoke([this] {
      std::unordered_set<RouterID> out;
      Lock_t l(m_AuthedLinksMutex);
      for (const auto& [router, link] : m_AuthedLinks)
        out.emplace(router);
      return out;
    });
    for (const auto& remote : remotes)
      co_await CloseSessionTo(remote);
  }

  runtime::Task<void>
  ILinkLayer::RenegotiateAllSessions()
  {
    co_await m_Actor.invoke([this]() -> runtime::Task<void> {
      std::vector<std::shared_ptr<ILinkSession>> sessions;
      {
        Lock_t l(m_AuthedLinksMutex);
        for (const auto& [router, link] : m_AuthedLinks)
          sessions.emplace_back(link);
      }
      for (const auto& s : sessions)
      {
        if (co_await s->RenegotiateSession())
          log::info(logcat, "renegotiated session");
        else
          log::warning(logcat, "failed to renegotiate session");
        if (not co_await TryScheduleOnActor(m_Actor))
          co_return;
      }
    });
  }

  void
  ILinkLayer::Stop()
  {
    if (auto repeater = std::exchange(m_TickRepeater, nullptr))
      repeater->stop();
    m_RecvQueue.disable();
    if (auto* w = m_RecvWaiter.exchange(nullptr, std::memory_order_seq_cst); w and w->handle)
    {
      if (m_Actor.running())
      {
        try
        {
          const bool need_defer = m_Actor.on_actor();
          m_Actor.dispatch([&actor = m_Actor, need_defer, h = w->handle]() -> runtime::Task<void> {
            if (need_defer)
            {
              try
              {
                if (not co_await actor.defer())
                  co_return;
              }
              catch (const runtime::ActorNotRunning&)
              {
                co_return;
              }
            }
            h.resume();
          });
        }
        catch (const std::runtime_error& e)
        {
          log::debug(logcat, "link actor stopped before waking recv waiter: {}", e.what());
        }
      }
    }
    if (m_Actor.running() and not m_Actor.on_actor())
    {
      auto ftr = std::make_shared<runtime::CompletionFuture>();
      m_Actor.dispatch(
          [this, prom = runtime::CompletionPromise{ftr}]() mutable -> runtime::Task<void> {
            co_await CloseAllSessions();
            prom.finish();
          });
      const bool closed = ftr->wait();
      log::debug(logcat, "link layer {} CloseAllSessions completed={}", Name(), closed);
    }
    else if (m_Actor.on_actor())
    {
      m_Actor.dispatch([this] { return CloseAllSessions(); });
    }
    m_Actor.stop();
    if (m_udp)
      m_udp->close();
  }

  runtime::Task<void>
  ILinkLayer::CloseSessionTo(RouterID remote)
  {
    co_await m_Actor.invoke([this, remote]() -> runtime::Task<void> {
      static constexpr auto CloseGraceWindow = 500ms;
      const auto now = Now();
      std::vector<std::shared_ptr<ILinkSession>> toClose;
      {
        Lock_t l(m_AuthedLinksMutex);
        RouterID r = remote;
        log::info(logcat, "Closing all to {}", r);
        for (auto [itr, end] = m_AuthedLinks.equal_range(r); itr != end;)
        {
          toClose.emplace_back(itr->second);
          m_RecentlyClosed.emplace(itr->second->GetRemoteEndpoint(), now + CloseGraceWindow);
          itr = m_AuthedLinks.erase(itr);
        }
      }
      for (auto& s : toClose)
      {
        co_await s->Close();
        if (not co_await TryScheduleOnActor(m_Actor))
          co_return;
      }
      co_await m_Events.OnSessionClosed(remote);
    });
  }

  runtime::Task<void>
  ILinkLayer::KeepAliveSessionTo(RouterID remote)
  {
    co_await m_Actor.invoke([this, remote]() -> runtime::Task<void> {
      std::vector<std::shared_ptr<ILinkSession>> toPing;
      {
        Lock_t l(m_AuthedLinksMutex);
        for (auto [itr, end] = m_AuthedLinks.equal_range(remote); itr != end; ++itr)
        {
          if (itr->second->ShouldPing())
            toPing.emplace_back(itr->second);
        }
      }
      for (auto& s : toPing)
      {
        log::debug(logcat, "keepalive to {}", remote);
        co_await s->SendKeepAlive();
        if (not co_await TryScheduleOnActor(m_Actor))
          co_return;
      }
    });
  }

  runtime::Task<void>
  ILinkLayer::SendTo_LL(const SockAddr& to, std::span<const byte_t> pkt)
  {
    if (not co_await m_udp->send(to, pkt))
      log::error(logcat, "could not send udp packet to {}", to);
  }

  runtime::Task<bool>
  ILinkLayer::SendManyTo_LL(const SockAddr& to, std::span<const std::span<const byte_t>> pkts)
  {
    if (not m_udp)
    {
      log::error(logcat, "could not send udp packets to {}: udp handle closed", to);
      co_return false;
    }
    if (not co_await m_udp->SendMMsg(to, pkts))
    {
      log::error(logcat, "could not send udp packets to {}", to);
      co_return false;
    }
    co_return true;
  }

  runtime::Task<ILinkSession::DeliveryStatus>
  ILinkLayer::SendTo(RouterID remote, ILinkSession::Message_t pkt, uint16_t priority)
  {
    auto s = co_await m_Actor.invoke([this, remote] {
      std::shared_ptr<ILinkSession> best;
      Lock_t l(m_AuthedLinksMutex);
      // pick lowest backlog session
      size_t min = std::numeric_limits<size_t>::max();

      for (auto [itr, end] = m_AuthedLinks.equal_range(remote); itr != end; ++itr)
      {
        if (not itr->second || not itr->second->IsEstablished())
          continue;
        if (const auto backlog = itr->second->SendQueueBacklog(); backlog < min)
        {
          best = itr->second;
          min = backlog;
        }
      }
      return best;
    });
    if (not s)
      co_return ILinkSession::DeliveryStatus::eDeliveryDropped;

    co_return co_await s->SendMessageBuffer(std::move(pkt), priority);
  }

  runtime::Task<std::vector<ILinkLayer::OutboundMessageItem>>
  ILinkLayer::SendBatchNoWait(RouterID remote, std::vector<OutboundMessageItem> batch)
  {
    if (batch.empty())
      co_return {};
    auto s = co_await m_Actor.invoke([this, remote] {
      std::shared_ptr<ILinkSession> best;
      Lock_t l(m_AuthedLinksMutex);
      size_t min = std::numeric_limits<size_t>::max();
      for (auto [itr, end] = m_AuthedLinks.equal_range(remote); itr != end; ++itr)
      {
        if (not itr->second || not itr->second->IsEstablished())
          continue;
        if (const auto backlog = itr->second->SendQueueBacklog(); backlog < min)
        {
          best = itr->second;
          min = backlog;
        }
      }
      return best;
    });
    if (not s)
      co_return batch;

    bool queued_fast = false;
    for (auto& item : batch)
    {
      if (s->QueueMessageBuffer(item.message, item.priority))
      {
        queued_fast = true;
      }
      else
      {
        co_await s->SendMessageBuffer(std::move(item.message), item.priority);
      }
    }
    if (queued_fast)
      s->FlushQueuedMessages();
    co_return {};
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

  const SecretKey&
  ILinkLayer::RouterEncryptionSecret() const
  {
    return m_RouterEncSecret;
  }

  bool
  ILinkLayer::IsCompatable(const llarp::RouterContact& other) const
  {
    const auto us = Name();
    for (const auto& ai : other.addrs)
      if (ai.dialect == us)
        return true;
    return false;
  }

  ILinkEventHandler&
  ILinkLayer::Events() const
  {
    return m_Events;
  }

  runtime::Actor&
  ILinkLayer::Worker() const
  {
    return m_Worker;
  }

  bool
  ILinkLayer::operator<(const ILinkLayer& other) const
  {
    auto rankA = Rank(), rankB = other.Rank();
    auto nameA = Name(), nameB = other.Name();
    return std::tie(rankA, nameA, m_ourAddr) < std::tie(rankB, nameB, other.m_ourAddr);
  }

  AbstractRouter*
  ILinkLayer::Router() const
  {
    return m_Router;
  }

  const SockAddr&
  ILinkLayer::LocalSocketAddr() const
  {
    return m_ourAddr;
  }

  runtime::Actor&
  ILinkLayer::actor() const
  {
    return m_Actor;
  }

  const EventLoop_ptr&
  ILinkLayer::Loop() const
  {
    return m_Loop;
  }

  std::optional<int>
  ILinkLayer::GetUDPFD() const
  {
    if (not m_udp)
      return std::nullopt;
    return m_udp->file_descriptor();
  }

  std::optional<detail::SendMMsgResult>
  ILinkLayer::TrySendUDPMMsg(
      const SockAddr& dest, std::span<const std::span<const byte_t>> bufs) const
  {
    if (not m_udp)
      return std::nullopt;
    return m_udp->TrySendMMsg(dest, bufs);
  }

  runtime::Task<void>
  ILinkEventHandler::HandleLinkMessages(
      std::shared_ptr<ILinkSession> session, std::vector<ILinkSession::MessageSlice> msgs)
  {
    for (const auto& msg : msgs)
      co_await HandleLinkMessage(session, msg.Span());
  }

  runtime::Task<void>
  ILinkEventHandler::OnBeforeConnect(RouterContact rc)
  {
    (void)rc;
    return runtime::make_ready_task();
  }

  bool
  ILinkLayer::RecvWaiter::await_ready() const noexcept
  {
    return false;
  }

  void
  ILinkLayer::RecvWaiter::await_resume() const noexcept
  {}

}  // namespace llarp
