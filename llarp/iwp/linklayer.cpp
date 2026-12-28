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
#include <sodium/crypto_shorthash_siphash24.h>
#include <sodium/randombytes.h>
#include <cstring>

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
  {
    static_assert(
        std::tuple_size_v<decltype(m_IntroReplayKey)> == crypto_shorthash_siphashx24_KEYBYTES);
    randombytes_buf(m_IntroReplayKey.data(), m_IntroReplayKey.size());
  }

  std::pair<uint64_t, uint64_t>
  LinkLayer::HashIntroBody(std::span<const byte_t> introBody) const noexcept
  {
    static_assert(crypto_shorthash_siphashx24_BYTES == 2 * sizeof(uint64_t));
    std::array<unsigned char, crypto_shorthash_siphashx24_BYTES> out{};
    crypto_shorthash_siphashx24(
        out.data(),
        reinterpret_cast<const unsigned char*>(introBody.data()),
        introBody.size(),
        m_IntroReplayKey.data());
    uint64_t h1 = 0;
    uint64_t h2 = 0;
    std::memcpy(&h1, out.data(), sizeof(h1));
    std::memcpy(&h2, out.data() + sizeof(h1), sizeof(h2));
    return {h1, h2};
  }

  bool
  LinkLayer::IsIntroReplayed(std::span<const byte_t> introBody, llarp_time_t now)
  {
    const auto [h1, h2] = HashIntroBody(introBody);
    m_IntroReplayFilter.MaybeRotate(now);
    return m_IntroReplayFilter.Contains(h1, h2);
  }

  bool
  LinkLayer::RecordIntro(std::span<const byte_t> introBody, llarp_time_t now)
  {
    const auto [h1, h2] = HashIntroBody(introBody);
    return m_IntroReplayFilter.Insert(h1, h2, now);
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
    std::vector<std::shared_ptr<Session>> touched;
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
          auto iwp_session = std::static_pointer_cast<Session>(session);
          if (iwp_session->IsEstablished())
          {
            iwp_session->RecvEstablished(std::move(pkt));
            if (std::ranges::find(touched, iwp_session) == touched.end())
              touched.push_back(std::move(iwp_session));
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
              if (has_last and last_session == session)
              {
                has_last = false;
                last_session.reset();
              }
            }
            else if (std::ranges::find(touched, iwp_session) == touched.end())
              touched.push_back(std::move(iwp_session));
          }
        }
      }
      for (auto& s : touched)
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
        {
          locked->ClearPlaintextQueued();
          m_PlaintextOverflow.store(true, std::memory_order_release);
          static std::atomic<uint64_t> overflows{0};
          const auto n = overflows.fetch_add(1, std::memory_order_relaxed) + 1;
          if (n == 1 or (n % 100) == 0)
            log::warning(
                logcat,
                "plaintext ready queue full, falling back to session scan (total overflows={})",
                n);
        }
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
    if (m_PlaintextOverflow.exchange(false, std::memory_order_acq_rel))
    {
      std::vector<std::shared_ptr<Session>> overflowSessions;
      {
        Lock_t l(m_AuthedLinksMutex);
        for (const auto& [id, link] : m_AuthedLinks)
        {
          if (auto s = std::dynamic_pointer_cast<Session>(link); s and s->HasPendingPlaintext())
            overflowSessions.emplace_back(std::move(s));
        }
      }
      {
        Lock_t l(m_PendingMutex);
        for (const auto& [addr, link] : m_Pending)
        {
          if (auto s = std::dynamic_pointer_cast<Session>(link); s and s->HasPendingPlaintext())
            overflowSessions.emplace_back(std::move(s));
        }
      }
      for (auto& s : overflowSessions)
      {
        co_await s->HandlePlaintext();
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

}  // namespace llarp::iwp
