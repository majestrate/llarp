#include <llarp/util/alloc.h>
#include <llarp/iwp/linklayer.hpp>
#include <llarp/net/sock_addr.hpp>
#include <llarp/iwp/session.hpp>
#include <algorithm>
#include <cstdint>
#include <llarp/config/key_manager.hpp>
#include <llarp/constants/link_layer.hpp>
#include <memory>
#include <unordered_set>

#include <llarp/util/logging.hpp>
#include <llarp/router/abstractrouter.hpp>

namespace llarp::iwp
{
  static auto logcat = log::Cat("iwp");

  LinkLayer::LinkLayer(
      std::shared_ptr<KeyManager> keyManager,
      std::shared_ptr<EventLoop> ev,
      ILinkEventHandler& events,
      runtime::Actor& worker,
      bool allowInbound)
      : ILinkLayer{keyManager, ev, events, worker}, m_Inbound{allowInbound}
  {}

  std::shared_ptr<Session>
  LinkLayer::SessionForAddr(const SockAddr& addr) const
  {
    if (auto itr = m_AuthedAddrs.find(addr); itr != m_AuthedAddrs.end())
    {
      if (auto s_itr = m_AuthedLinks.find(itr->second); s_itr != m_AuthedLinks.end())
      {
        return std::dynamic_pointer_cast<Session>(s_itr->second);
      }
    }
    if (auto itr = m_Pending.find(addr); itr != m_Pending.end())
    {
      return std::dynamic_pointer_cast<Session>(itr->second);
    }
    log::error(logcat, "No session for addr: {}", addr);
    return nullptr;
  }

  std::string_view
  LinkLayer::Name() const
  {
    return "iwp";
  }

  std::string
  LinkLayer::PrintableName() const
  {
    if (m_Inbound)
      return "inbound iwp link";
    else
      return "outbound iwp link";
  }

  uint16_t
  LinkLayer::Rank() const
  {
    return 2;
  }

  LinkLayer::~LinkLayer() = default;

  Hasher*
  LinkLayer::hasher()
  {
    return Router()->linkHasher().get();
  }

  runtime::Task<void>
  LinkLayer::RunRecvLoop()
  {
    auto& ownActor = actor();
    if (not co_await ownActor.schedule())
      co_return;
    std::vector<Session*> touched;
    touched.reserve(8);
    while (true)
    {
      auto packets = co_await RecvFrom();
      if (packets.empty())
        co_return;
      touched.clear();
      SockAddr last_from{};
      std::shared_ptr<ILinkSession> last_session;
      bool has_last = false;
      for (auto& [from, pkt] : packets)
      {
        std::shared_ptr<ILinkSession> session;
        bool isNewSession = false;
        if (has_last and from == last_from)
        {
          session = last_session;
        }
        else
        {
          Lock_t authedLock{m_AuthedLinksMutex};
          auto itr = m_AuthedAddrs.find(from);
          if (itr == m_AuthedAddrs.end())
          {
            Lock_t lock{m_PendingMutex};
            auto it = m_Pending.find(from);
            if (it == m_Pending.end())
            {
              if (not m_Inbound)
                continue;
              if (m_Pending.size() >= MaxPendingSessions)
              {
                log::warning(
                    logcat, "dropping inbound session from {}: pending session limit", from);
                continue;
              }
              if (not AllowInboundIntro(Now()))
              {
                log::warning(logcat, "dropping inbound session from {}: intro rate limit", from);
                continue;
              }
              isNewSession = true;
              it = m_Pending.emplace(from, std::make_shared<Session>(this, from)).first;
            }
            session = it->second;
          }
          else
          {
            if (auto s_itr = m_AuthedLinks.find(itr->second); s_itr != m_AuthedLinks.end())
              session = s_itr->second;
          }
          if (session and not isNewSession)
          {
            last_from = from;
            last_session = session;
            has_last = true;
          }
        }
        if (session)
        {
          auto* iwp_session = static_cast<Session*>(session.get());
          if (iwp_session->IsEstablished())
          {
            iwp_session->RecvEstablished(std::move(pkt));
            if (std::ranges::find(touched, iwp_session) == touched.end())
              touched.push_back(iwp_session);
          }
          else
          {
            bool success = co_await session->Recv_LL(std::move(pkt));
            if (not success)
            {
              log::debug(logcat, "handshake failed; removing from pending sessions list");
              Lock_t lock{m_PendingMutex};
              if (auto pending = m_Pending.find(from);
                  pending != m_Pending.end() and pending->second == session)
                m_Pending.erase(pending);
            }
            else if (std::ranges::find(touched, iwp_session) == touched.end())
              touched.push_back(iwp_session);
          }
        }
      }
      for (auto* s : touched)
        s->FlushCryptoQueues();
    }
  }

  std::shared_ptr<ILinkSession>
  LinkLayer::NewOutboundSession(const RouterContact& rc, const AddressInfo& ai)
  {
    if (m_Inbound)
      throw std::logic_error{"inbound link cannot make outbound sessions"};
    return std::make_shared<Session>(this, rc, ai);
  }

  void
  LinkLayer::WakeupPlaintext(std::weak_ptr<Session> session)
  {
    if (auto locked = session.lock())
    {
      if (locked->TryMarkPlaintextQueued())
      {
        if (m_PlaintextReady.tryPushBack(std::move(session)) != thread::QueueReturn::Success)
          locked->ClearPlaintextQueued();
      }
    }
    WakeupPlaintext();
  }

  void
  LinkLayer::WakeupPlaintext()
  {
    auto& ownActor = actor();
    if (not ownActor.running())
      return;
    m_PlaintextDirty.store(true, std::memory_order_seq_cst);
    if (m_PlaintextScheduled.exchange(true, std::memory_order_seq_cst))
      return;
    ownActor.dispatch([this] { return RunScheduledWakeup(); });
  }

  runtime::Task<void>
  LinkLayer::RunScheduledWakeup()
  {
    auto& ownActor = actor();
    if (not co_await ownActor.defer())
    {
      m_PlaintextScheduled.store(false, std::memory_order_seq_cst);
      co_return;
    }
    while (m_PlaintextDirty.exchange(false, std::memory_order_seq_cst))
    {
      co_await HandleWakeupPlaintext();
      if (not co_await ownActor.schedule())
        break;
    }
    m_PlaintextScheduled.store(false, std::memory_order_seq_cst);
    if (m_PlaintextDirty.load(std::memory_order_seq_cst) and ownActor.running()
        and not m_PlaintextScheduled.exchange(true, std::memory_order_seq_cst))
    {
      ownActor.dispatch([this] { return RunScheduledWakeup(); });
    }
  }

  size_t
  LinkLayer::SessionAddrHash::hash(const std::shared_ptr<Session>& s) const
  {
    std::hash<SockAddr> h{};
    return h(s->GetRemoteEndpoint());
  }

  void
  LinkLayer::TriggerHashing(std::shared_ptr<Session> s)
  {
    auto& ownActor = actor();
    if (ownActor.on_actor())
    {
      m_CollectHash.emplace(std::move(s));
      if (ownActor.running() and not m_HashingScheduled.exchange(true, std::memory_order_acq_rel))
        ownActor.dispatch([this] { return FlushHashing(); });
      return;
    }
    if (not ownActor.running())
      return;
    ownActor.dispatch([this, s = std::move(s)]() mutable { return EnqueueHashing(std::move(s)); });
  }

  runtime::Task<void>
  LinkLayer::EnqueueHashing(std::shared_ptr<Session> s)
  {
    auto& ownActor = actor();
    if (not co_await ownActor.schedule())
      co_return;
    m_CollectHash.emplace(std::move(s));
    if (ownActor.running() and not m_HashingScheduled.exchange(true, std::memory_order_acq_rel))
      co_await FlushHashing();
    log::debug(logcat, "trigger hashing");
  }

  runtime::Task<void>
  LinkLayer::FlushHashing()
  {
    auto& ownActor = actor();
    if (not co_await ownActor.defer())
    {
      m_HashingScheduled.store(false, std::memory_order_release);
      co_return;
    }
    while (not m_CollectHash.empty())
    {
      auto sessions = std::exchange(m_CollectHash, {});
      for (auto& session : sessions)
      {
        co_await session->TriggerHashGen();
        if (not co_await ownActor.schedule())
        {
          m_HashingScheduled.store(false, std::memory_order_release);
          co_return;
        }
      }
    }
    m_HashingScheduled.store(false, std::memory_order_release);
    if (not m_CollectHash.empty() and ownActor.running()
        and not m_HashingScheduled.exchange(true, std::memory_order_acq_rel))
    {
      ownActor.dispatch([this] { return FlushHashing(); });
    }
  }

  runtime::Task<void>
  LinkLayer::HandleWakeupPlaintext()
  {
    auto& ownActor = actor();
    if (not co_await ownActor.schedule())
      co_return;
    while (auto maybe = m_PlaintextReady.tryPopFront())
    {
      if (auto session = maybe->lock())
      {
        session->ClearPlaintextQueued();
        co_await session->HandlePlaintext();
        if (not co_await ownActor.schedule())
          co_return;
      }
    }
  }

  size_t
  LinkLayer::SessionAddrHash::operator()(const std::shared_ptr<Session>& s) const
  {
    return hash(s);
  }

  bool
  LinkLayer::AllowInboundIntro(llarp_time_t now)
  {
    if (m_IntroWindowStart == 0s or now - m_IntroWindowStart >= 1s)
    {
      m_IntroWindowStart = now;
      m_IntrosThisWindow = 0;
    }
    if (m_IntrosThisWindow >= MaxInboundIntrosPerSecond)
      return false;
    ++m_IntrosThisWindow;
    m_SeenIntros.Decay(now);
    return true;
  }

  bool
  LinkLayer::AcceptIntroSignature(const Signature& sig, llarp_time_t now)
  {
    m_SeenIntros.Decay(now);
    if (m_SeenIntros.Contains(sig.as_array()))
      return false;
    return m_SeenIntros.Insert(sig.as_array(), now);
  }

  bool
  LinkLayer::HasPendingIdentity(const PubKey& ident, const SockAddr& except) const
  {
    Lock_t lock{m_PendingMutex};
    for (const auto& [addr, link] : m_Pending)
    {
      if (addr == except)
        continue;
      auto* session = dynamic_cast<Session*>(link.get());
      if (session and session->ExpectedIdent() == ident)
        return true;
    }
    return false;
  }

}  // namespace llarp::iwp
