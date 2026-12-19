#include <llarp/util/alloc.h>
#include "linklayer.hpp"
#include <llarp/net/sock_addr.hpp>
#include "session.hpp"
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
    RunWakeupLoop();
    RunHashingLoop();
  }

  runtime::FireAndForget
  LinkLayer::RunWakeupLoop()
  {
    auto waker = m_Wakeup;
    while (waker && co_await waker->Wait())
      HandleWakeupPlaintext();
  }

  runtime::FireAndForget
  LinkLayer::RunHashingLoop()
  {
    auto waker = m_HashingWakeup;
    while (waker && co_await waker->Wait())
      FlushHashing();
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

  runtime::FireAndForget
  LinkLayer::RunRecvLoop()
  {
    co_await actor().schedule();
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
            LogDebug("Brand new session failed; removing from pending sessions list");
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

  runtime::FireAndForget
  LinkLayer::WakeupPlaintext()
  {
    if (not actor().running())
    {
      m_Wakeup->Trigger();
      log::debug(logcat, "wakeup plaintext");
      co_return;
    }
    if (m_PlaintextScheduled.exchange(true, std::memory_order_acq_rel))
      co_return;
    co_await actor().defer();
    m_PlaintextScheduled.store(false, std::memory_order_release);
    HandleWakeupPlaintext();
  }

  size_t
  LinkLayer::SessionAddrHash::hash(const std::shared_ptr<Session>& s) const
  {
    std::hash<SockAddr> h{};
    return h(s->GetRemoteEndpoint());
  }

  runtime::FireAndForget
  LinkLayer::TriggerHashing(std::shared_ptr<Session> s)
  {
    co_await actor().schedule();
    m_CollectHash.emplace(std::move(s));
    if (actor().running())
      FlushHashing();
    else
      m_HashingWakeup->Trigger();
    log::debug(logcat, "trigger hashing");
  }

  runtime::FireAndForget
  LinkLayer::FlushHashing()
  {
    if (actor().running())
    {
      if (m_HashingScheduled.exchange(true, std::memory_order_acq_rel))
        co_return;
      co_await actor().defer();
      m_HashingScheduled.store(false, std::memory_order_release);
    }
    else
    {
      co_await actor().schedule();
    }
    for (auto& session : m_CollectHash)
      session->TriggerHashGen();
    m_CollectHash.clear();
  }

  runtime::FireAndForget
  LinkLayer::HandleWakeupPlaintext()
  {
    co_await actor().schedule();
    // Copy bare pointers out first because HandlePlaintext can end up removing themselves from
    // the structures.
    m_WakingUp.clear();  // Reused to minimize allocations.
    {
      Lock_t l(m_AuthedLinksMutex);
      for (const auto& [router_id, session] : m_AuthedLinks)
        m_WakingUp.push_back(session.get());
    }
    {
      Lock_t l(m_PendingMutex);
      for (const auto& [addr, session] : m_Pending)
        m_WakingUp.push_back(session.get());
    }
    for (auto* session : m_WakingUp)
      session->HandlePlaintext();
  }

}  // namespace llarp::iwp
