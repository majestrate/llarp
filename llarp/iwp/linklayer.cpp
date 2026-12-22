#include <llarp/util/alloc.h>
#include <llarp/iwp/linklayer.hpp>
#include <llarp/net/sock_addr.hpp>
#include <llarp/iwp/session.hpp>
#include <cstdint>
#include <llarp/config/key_manager.hpp>
#include <memory>
#include <unordered_set>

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
      : ILinkLayer{keyManager, ev, events, worker}
      , m_Wakeup{ev->make_waker()}
      , m_HashingWakeup{ev->make_waker()}
      , m_Inbound{allowInbound}
  {
    Loop()->spawn(RunWakeupLoop());
    Loop()->spawn(RunHashingLoop());
  }

  runtime::Task<void>
  LinkLayer::RunWakeupLoop()
  {
    auto waker = m_Wakeup;
    while (waker && co_await waker->Wait())
    {
      co_await HandleWakeupPlaintext();
      if (not Loop()->running())
        co_return;
      co_await Loop()->schedule();
    }
  }

  runtime::Task<void>
  LinkLayer::RunHashingLoop()
  {
    auto waker = m_HashingWakeup;
    while (waker && co_await waker->Wait())
    {
      co_await FlushHashing();
      if (not Loop()->running())
        co_return;
      co_await Loop()->schedule();
    }
  }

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

  LinkLayer::~LinkLayer()
  {}

  Hasher*
  LinkLayer::hasher()
  {
    return Router()->linkHasher().get();
  }

  runtime::Task<void>
  LinkLayer::RunRecvLoop()
  {
    if (not co_await actor().schedule())
      co_return;
    while (true)
    {
      auto packets = co_await RecvFrom();
      if (packets.empty())
        co_return;
      bool receivedAny = false;
      for (auto& [from, pkt] : packets)
      {
        std::shared_ptr<ILinkSession> session;
        bool isNewSession = false;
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
        }
        if (session)
        {
          bool success = co_await session->Recv_LL(std::move(pkt));
          if (not success and isNewSession)
          {
            log::debug(logcat, "Brand new session failed; removing from pending sessions list");
            Lock_t lock{m_PendingMutex};
            m_Pending.erase(from);
          }
          receivedAny = true;
        }
      }
      if (receivedAny)
        WakeupPlaintext();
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
  LinkLayer::WakeupPlaintext()
  {
    if (not actor().running())
    {
      if (not actor().started())
      {
        m_Wakeup->Trigger();
        log::debug(logcat, "wakeup plaintext");
      }
      return;
    }
    m_PlaintextDirty.store(true, std::memory_order_release);
    if (m_PlaintextScheduled.exchange(true, std::memory_order_acq_rel))
      return;
    actor().dispatch([this] { return RunScheduledWakeup(); });
  }

  runtime::Task<void>
  LinkLayer::RunScheduledWakeup()
  {
    if (not co_await actor().defer())
    {
      m_PlaintextScheduled.store(false, std::memory_order_release);
      co_return;
    }
    while (m_PlaintextDirty.exchange(false, std::memory_order_acq_rel))
    {
      co_await HandleWakeupPlaintext();
      if (not co_await actor().schedule())
        break;
    }
    m_PlaintextScheduled.store(false, std::memory_order_release);
    if (m_PlaintextDirty.load(std::memory_order_acquire) and actor().running()
        and not m_PlaintextScheduled.exchange(true, std::memory_order_acq_rel))
    {
      actor().dispatch([this] { return RunScheduledWakeup(); });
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
    if (actor().on_actor())
    {
      m_CollectHash.emplace(std::move(s));
      if (actor().running())
      {
        if (not m_HashingScheduled.exchange(true, std::memory_order_acq_rel))
          actor().dispatch([this] { return FlushHashing(); });
      }
      else if (not actor().started())
      {
        m_HashingWakeup->Trigger();
      }
      return;
    }
    actor().dispatch([this, s = std::move(s)]() mutable { return EnqueueHashing(std::move(s)); });
  }

  runtime::Task<void>
  LinkLayer::EnqueueHashing(std::shared_ptr<Session> s)
  {
    if (not co_await actor().schedule())
      co_return;
    m_CollectHash.emplace(std::move(s));
    if (actor().running())
    {
      if (not m_HashingScheduled.exchange(true, std::memory_order_acq_rel))
        co_await FlushHashing();
    }
    else if (not actor().started())
    {
      m_HashingWakeup->Trigger();
    }
    log::debug(logcat, "trigger hashing");
  }

  runtime::Task<void>
  LinkLayer::FlushHashing()
  {
    if (actor().running())
    {
      if (not co_await actor().defer())
      {
        m_HashingScheduled.store(false, std::memory_order_release);
        co_return;
      }
    }
    else
    {
      if (not co_await actor().schedule())
      {
        m_HashingScheduled.store(false, std::memory_order_release);
        co_return;
      }
    }
    while (not m_CollectHash.empty())
    {
      auto sessions = std::exchange(m_CollectHash, {});
      for (auto& session : sessions)
      {
        co_await session->TriggerHashGen();
        if (not co_await actor().schedule())
        {
          m_HashingScheduled.store(false, std::memory_order_release);
          co_return;
        }
      }
    }
    m_HashingScheduled.store(false, std::memory_order_release);
    if (not m_CollectHash.empty() and actor().running()
        and not m_HashingScheduled.exchange(true, std::memory_order_acq_rel))
    {
      actor().dispatch([this] { return FlushHashing(); });
    }
  }

  runtime::Task<void>
  LinkLayer::HandleWakeupPlaintext()
  {
    if (not co_await actor().schedule())
      co_return;
    // Snapshot shared_ptrs so HandlePlaintext can safely suspend and mutate session maps.
    std::vector<std::shared_ptr<ILinkSession>> wakingUp;
    {
      Lock_t l(m_AuthedLinksMutex);
      wakingUp.reserve(m_AuthedLinks.size());
      for (const auto& [router_id, session] : m_AuthedLinks)
        wakingUp.push_back(session);
    }
    {
      Lock_t l(m_PendingMutex);
      for (const auto& [addr, session] : m_Pending)
        wakingUp.push_back(session);
    }
    for (auto& session : wakingUp)
    {
      co_await session->HandlePlaintext();
      if (not co_await actor().schedule())
        co_return;
    }
  }

}  // namespace llarp::iwp
