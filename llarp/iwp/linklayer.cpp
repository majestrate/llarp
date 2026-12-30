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
#include <llarp/util/aligned.hpp>
#include <cstring>

namespace llarp::iwp
{
  static auto logcat = log::Cat("iwp");

  namespace
  {
    struct ResolvedSession
    {
      Session* ptr = nullptr;
      std::shared_ptr<Session> looked_up;
    };

    ResolvedSession
    ResolveSessionForPacket(
        LinkLayer* layer,
        const SockAddr& from,
        bool& has_last,
        SockAddr& last_from,
        std::shared_ptr<Session>& last_session,
        util::NullMutex& authed_mutex,
        std::unordered_map<SockAddr, RouterID>& authed_addrs,
        std::unordered_multimap<RouterID, std::shared_ptr<ILinkSession>>& authed_links,
        util::NullMutex& pending_mutex,
        std::unordered_map<SockAddr, std::shared_ptr<ILinkSession>>& pending,
        bool allow_inbound,
        size_t max_pending)
    {
      if (has_last and from == last_from)
        return {.ptr = last_session.get(), .looked_up = {}};

      std::shared_ptr<ILinkSession> session;
      bool isNewSession = false;
      {
        util::NullLock authedLock{authed_mutex};
        auto itr = authed_addrs.find(from);
        if (itr == authed_addrs.end())
        {
          util::NullLock lock{pending_mutex};
          auto it = pending.find(from);
          if (it == pending.end())
          {
            if (not allow_inbound)
              return {};
            if (pending.size() >= max_pending)
            {
              log::warning(logcat, "dropping inbound session from {}: pending session limit", from);
              return {};
            }
            isNewSession = true;
            it = pending.emplace(from, std::make_shared<Session>(layer, from)).first;
          }
          session = it->second;
        }
        else
        {
          if (auto s_itr = authed_links.find(itr->second); s_itr != authed_links.end())
            session = s_itr->second;
        }
      }
      if (not session)
        return {};
      auto looked_up = std::static_pointer_cast<Session>(std::move(session));
      Session* iwp_ptr = looked_up.get();
      if (not isNewSession)
      {
        last_from = from;
        last_session = looked_up;
        has_last = true;
      }
      return {.ptr = iwp_ptr, .looked_up = std::move(looked_up)};
    }
  }  // namespace

  LinkLayer::LinkLayer(
      std::shared_ptr<KeyManager> keyManager,
      std::shared_ptr<EventLoop> ev,
      ILinkEventHandler& events,
      runtime::Actor& worker,
      bool allowInbound,
      size_t maxIntrosPerMinute)
      : ILinkLayer{keyManager, ev, events, worker}
      , m_Inbound{allowInbound}
      , m_MaxIntrosPerMinute{maxIntrosPerMinute}
  {
    static_assert(
        std::tuple_size_v<decltype(m_IntroReplayKey)> == crypto_shorthash_siphashx24_KEYBYTES);
    llarp::Randomize(m_IntroReplayKey);
    llarp::Randomize(m_IntroBucketSalt);
  }

  void
  LinkLayer::MaybeRotateIntroBucketSalt(llarp_time_t now) noexcept
  {
    if (m_IntroBucketSaltLastRotate == std::nullopt)
    {
      m_IntroBucketSaltLastRotate = now;
      return;
    }
    auto& last_rotate = *m_IntroBucketSaltLastRotate;
    if (now < last_rotate)
      return;
    const auto elapsed = now - last_rotate;
    if (elapsed >= IntroBucketSaltRotateInterval)
    {
      if (elapsed < IntroBucketSaltRotateInterval + (IntroReplayRotateInterval * 2))
        m_PrevIntroBucketSalt = m_IntroBucketSalt;
      else
        m_PrevIntroBucketSalt.reset();
      llarp::Randomize(m_IntroBucketSalt);
      last_rotate = now;
      return;
    }
    if (m_PrevIntroBucketSalt != std::nullopt and elapsed >= IntroReplayRotateInterval * 2)
    {
      m_PrevIntroBucketSalt.reset();
    }
  }

  uint64_t
  LinkLayer::IntroBucketHash(
      const SockAddr& from, const AlignedBuffer<sizeof(uint64_t)>& salt) const noexcept
  {
    const auto ip = from.getIPv6();
    std::array<unsigned char, sizeof(salt) + sizeof(ip)> input{};
    std::memcpy(input.data(), salt.data(), salt.size());
    std::memcpy(input.data() + salt.size(), &ip, sizeof(ip));
    static_assert(crypto_shorthash_siphash24_BYTES == sizeof(uint64_t));
    uint64_t bucketHash = 0;
    crypto_shorthash_siphash24(
        reinterpret_cast<unsigned char*>(&bucketHash),
        input.data(),
        input.size(),
        reinterpret_cast<const unsigned char*>(m_IntroReplayKey.data()));
    return bucketHash;
  }

  size_t
  LinkLayer::IntroReplayBucketIndex(
      const SockAddr& from, const AlignedBuffer<sizeof(uint64_t)>& salt) const noexcept
  {
    return static_cast<size_t>(IntroBucketHash(from, salt) % IntroReplayNumBuckets);
  }

  size_t
  LinkLayer::IntroReplayBucketIndex(const SockAddr& from) const noexcept
  {
    return IntroReplayBucketIndex(from, m_IntroBucketSalt);
  }

  std::pair<uint64_t, uint64_t>
  LinkLayer::HashIntro(const SockAddr& from, std::span<const byte_t> introBody) const noexcept
  {
    assert(introBody.size() == IntroReplayBodySize);
    const auto ip = from.getIPv6();
    std::array<unsigned char, sizeof(ip) + IntroReplayBodySize> input{};
    std::memcpy(input.data(), &ip, sizeof(ip));
    std::memcpy(input.data() + sizeof(ip), introBody.data(), introBody.size());

    static_assert(crypto_shorthash_siphashx24_BYTES == 2 * sizeof(uint64_t));
    std::array<unsigned char, crypto_shorthash_siphashx24_BYTES> out{};
    crypto_shorthash_siphashx24(
        out.data(),
        input.data(),
        input.size(),
        reinterpret_cast<const unsigned char*>(m_IntroReplayKey.data()));
    uint64_t h1 = 0;
    uint64_t h2 = 0;
    std::memcpy(&h1, out.data(), sizeof(h1));
    std::memcpy(&h2, out.data() + sizeof(h1), sizeof(h2));
    return {h1, h2};
  }

  size_t
  LinkLayer::IntroRateBucketIndex(const SockAddr& from) const noexcept
  {
    return static_cast<size_t>(IntroBucketHash(from, m_IntroBucketSalt) % IntroRateNumBuckets);
  }

  bool
  LinkLayer::AllowIntro(const SockAddr& from, llarp_time_t now) noexcept
  {
    if (m_MaxIntrosPerMinute == 0)
      return true;
    MaybeRotateIntroBucketSalt(now);
    auto& bucket = m_IntroRateBuckets[IntroRateBucketIndex(from)];

    if (bucket.lastRotate == std::nullopt)
    {
      bucket.lastRotate = now;
    }
    else
    {
      auto& last_rotate = *bucket.lastRotate;
      if (now >= last_rotate)
      {
        const auto elapsed = now - last_rotate;
        if (elapsed >= IntroRateWindow * 2)
        {
          bucket.previous = 0;
          bucket.current = 0;
          last_rotate = now;
        }
        else if (elapsed >= IntroRateWindow)
        {
          bucket.previous = bucket.current;
          bucket.current = 0;
          last_rotate += IntroRateWindow;
        }
      }
    }

    const auto wMs = static_cast<uint64_t>(IntroRateWindow.count());
    const auto elapsedMs = now >= *bucket.lastRotate
        ? std::min<uint64_t>(static_cast<uint64_t>((now - *bucket.lastRotate).count()), wMs)
        : uint64_t{0};
    const uint64_t weightedPrev = (uint64_t{bucket.previous} * (wMs - elapsedMs)) / wMs;
    const bool limited = (weightedPrev + uint64_t{bucket.current} >= m_MaxIntrosPerMinute);
    if (bucket.current < std::numeric_limits<uint32_t>::max())
      ++bucket.current;
    return not limited;
  }

  bool
  LinkLayer::IsIntroReplayed(
      const SockAddr& from, std::span<const byte_t> introBody, llarp_time_t now)
  {
    if (introBody.size() != IntroReplayBodySize)
      return true;
    MaybeRotateIntroBucketSalt(now);
    const auto [h1, h2] = HashIntro(from, introBody);
    auto& curBucket = m_IntroReplayBuckets[IntroReplayBucketIndex(from, m_IntroBucketSalt)];
    curBucket.MaybeRotate(now);
    if (curBucket.Contains(h1, h2))
      return true;
    if (m_PrevIntroBucketSalt != std::nullopt)
    {
      auto& prevBucket = m_IntroReplayBuckets[IntroReplayBucketIndex(from, *m_PrevIntroBucketSalt)];
      prevBucket.MaybeRotate(now);
      return prevBucket.Contains(h1, h2);
    }
    return false;
  }

  bool
  LinkLayer::RecordIntro(const SockAddr& from, std::span<const byte_t> introBody, llarp_time_t now)
  {
    if (introBody.size() != IntroReplayBodySize)
      return false;
    MaybeRotateIntroBucketSalt(now);
    const auto [h1, h2] = HashIntro(from, introBody);
    if (m_PrevIntroBucketSalt != std::nullopt)
    {
      const auto prevIdx = IntroReplayBucketIndex(from, *m_PrevIntroBucketSalt);
      const auto curIdx = IntroReplayBucketIndex(from, m_IntroBucketSalt);
      if (prevIdx != curIdx)
      {
        auto& prevBucket = m_IntroReplayBuckets[prevIdx];
        prevBucket.MaybeRotate(now);
        if (prevBucket.Contains(h1, h2))
          return false;
      }
    }
    auto& bucket = m_IntroReplayBuckets[IntroReplayBucketIndex(from, m_IntroBucketSalt)];
    return bucket.Insert(h1, h2, now);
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
      std::shared_ptr<Session> last_session;
      Session* last_touched = nullptr;
      bool has_last = false;
      for (auto& [from, pkt] : packets)
      {
        auto [iwp_ptr, looked_up] = ResolveSessionForPacket(
            this,
            from,
            has_last,
            last_from,
            last_session,
            m_AuthedLinksMutex,
            m_AuthedAddrs,
            m_AuthedLinks,
            m_PendingMutex,
            m_Pending,
            m_Inbound,
            MaxPendingSessions);
        if (not iwp_ptr)
          continue;

        auto mark_touched = [&]() {
          if (iwp_ptr == last_touched)
            return;
          last_touched = iwp_ptr;
          for (const auto& existing : touched)
          {
            if (existing.get() == iwp_ptr)
              return;
          }
          touched.push_back(looked_up ? std::move(looked_up) : last_session);
        };
        if (iwp_ptr->IsEstablished())
        {
          iwp_ptr->RecvEstablished(std::move(pkt));
          mark_touched();
          continue;
        }
        // Keep a strong ref alive across the coroutine suspension.
        auto session_ref = looked_up ? looked_up : last_session;
        if (co_await session_ref->Recv_LL(std::move(pkt)))
        {
          mark_touched();
          continue;
        }
        log::debug(logcat, "handshake failed; removing from pending sessions list");
        Lock_t lock{m_PendingMutex};
        if (auto pending = m_Pending.find(from);
            pending != m_Pending.end() and pending->second.get() == iwp_ptr)
          m_Pending.erase(pending);
        if (has_last and last_session.get() == iwp_ptr)
        {
          has_last = false;
          last_session.reset();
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
    const bool need_defer = ownActor.on_actor();
    ownActor.dispatch([this, need_defer] { return RunScheduledWakeup(need_defer); });
  }

  runtime::Task<void>
  LinkLayer::RunScheduledWakeup(bool need_defer)
  {
    auto& ownActor = actor();
    if (need_defer and not co_await ownActor.defer())
    {
      m_PlaintextScheduled.store(false, std::memory_order_seq_cst);
      co_return;
    }
    while (m_PlaintextDirty.exchange(false, std::memory_order_seq_cst))
    {
      co_await HandleWakeupPlaintext();
      if (not ownActor.on_actor() and not co_await ownActor.schedule())
        break;
    }
    m_PlaintextScheduled.store(false, std::memory_order_seq_cst);
    if (m_PlaintextDirty.load(std::memory_order_seq_cst) and ownActor.running()
        and not m_PlaintextScheduled.exchange(true, std::memory_order_seq_cst))
    {
      ownActor.dispatch([this] { return RunScheduledWakeup(true); });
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
