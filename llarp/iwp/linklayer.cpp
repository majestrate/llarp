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
#include <llarp/crypto/crypto.hpp>
#include <sodium/crypto_shorthash_siphash24.h>
#include <llarp/util/aligned.hpp>
#include <llarp/util/mem.hpp>
#include <cstring>

namespace llarp::iwp
{
  static auto logcat = log::Cat("iwp");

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
        std::tuple_size_v<decltype(m_IntroReplay.key)> == crypto_shorthash_siphashx24_KEYBYTES);
    llarp::Randomize(m_IntroReplay.key);
    llarp::Randomize(m_IntroReplay.bucketSalt);
  }

  void
  LinkLayer::MaybeRotateIntroBucketSalt(llarp_time_t now) noexcept
  {
    if (m_IntroReplay.bucketSaltLastRotate == std::nullopt)
    {
      m_IntroReplay.bucketSaltLastRotate = now;
      return;
    }
    auto& last_rotate = *m_IntroReplay.bucketSaltLastRotate;
    if (now < last_rotate)
      return;
    const auto elapsed = now - last_rotate;
    if (elapsed >= IntroBucketSaltRotateInterval)
    {
      if (elapsed < IntroBucketSaltRotateInterval + (IntroReplayRotateInterval * 2))
        m_IntroReplay.prevBucketSalt = m_IntroReplay.bucketSalt;
      else
        m_IntroReplay.prevBucketSalt.reset();
      llarp::Randomize(m_IntroReplay.bucketSalt);
      last_rotate = now;
      return;
    }
    if (m_IntroReplay.prevBucketSalt != std::nullopt and elapsed >= IntroReplayRotateInterval * 2)
    {
      m_IntroReplay.prevBucketSalt.reset();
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
        reinterpret_cast<const unsigned char*>(m_IntroReplay.key.data()));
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
    return IntroReplayBucketIndex(from, m_IntroReplay.bucketSalt);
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
        reinterpret_cast<const unsigned char*>(m_IntroReplay.key.data()));
    uint64_t h1 = 0;
    uint64_t h2 = 0;
    std::memcpy(&h1, out.data(), sizeof(h1));
    std::memcpy(&h2, out.data() + sizeof(h1), sizeof(h2));
    return {h1, h2};
  }

  size_t
  LinkLayer::IntroRateBucketIndex(const SockAddr& from) const noexcept
  {
    return static_cast<size_t>(
        IntroBucketHash(from, m_IntroReplay.bucketSalt) % IntroRateNumBuckets);
  }

  bool
  LinkLayer::AllowIntro(const SockAddr& from, llarp_time_t now) noexcept
  {
    if (m_MaxIntrosPerMinute == 0)
      return true;
    MaybeRotateIntroBucketSalt(now);
    auto& bucket = m_IntroReplay.rateBuckets[IntroRateBucketIndex(from)];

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
    auto& curBucket =
        m_IntroReplay.replayBuckets[IntroReplayBucketIndex(from, m_IntroReplay.bucketSalt)];
    curBucket.MaybeRotate(now);
    if (curBucket.Contains(h1, h2))
      return true;
    if (m_IntroReplay.prevBucketSalt != std::nullopt)
    {
      auto& prevBucket =
          m_IntroReplay.replayBuckets[IntroReplayBucketIndex(from, *m_IntroReplay.prevBucketSalt)];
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
    if (m_IntroReplay.prevBucketSalt != std::nullopt)
    {
      const auto prevIdx = IntroReplayBucketIndex(from, *m_IntroReplay.prevBucketSalt);
      const auto curIdx = IntroReplayBucketIndex(from, m_IntroReplay.bucketSalt);
      if (prevIdx != curIdx)
      {
        auto& prevBucket = m_IntroReplay.replayBuckets[prevIdx];
        prevBucket.MaybeRotate(now);
        if (prevBucket.Contains(h1, h2))
          return false;
      }
    }
    auto& bucket =
        m_IntroReplay.replayBuckets[IntroReplayBucketIndex(from, m_IntroReplay.bucketSalt)];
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
    co_await ownActor.invoke([this, &ownActor]() -> runtime::Task<void> {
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
          const bool ok = co_await session_ref->Recv_LL(std::move(pkt));
          if (not ownActor.on_actor())
            co_return;
          // Invalidate the batch-local cache across suspension: the session may have
          // closed or been replaced in m_Pending/m_AuthedAddrs while suspended.
          if (has_last and last_session.get() == iwp_ptr)
          {
            has_last = false;
            last_session.reset();
          }
          if (ok)
          {
            if (iwp_ptr != last_touched)
            {
              last_touched = iwp_ptr;
              bool already_touched = false;
              for (const auto& existing : touched)
              {
                if (existing.get() == iwp_ptr)
                {
                  already_touched = true;
                  break;
                }
              }
              if (not already_touched)
                touched.push_back(std::move(session_ref));
            }
            continue;
          }
          log::debug(logcat, "handshake failed; removing from pending sessions list");
          Lock_t lock{m_PendingMutex};
          if (auto pending = m_Pending.find(from);
              pending != m_Pending.end() and pending->second.get() == iwp_ptr)
            m_Pending.erase(pending);
        }
        for (auto& s : touched)
          s->FlushCryptoQueues();
      }
    });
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
      if (not ownActor.running())
        break;
      co_await HandleWakeupPlaintext();
      if (not ownActor.on_actor() and not co_await TryScheduleOnActor(ownActor))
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
    co_await ownActor.invoke([this, &ownActor, s = std::move(s)]() mutable -> runtime::Task<void> {
      m_CollectHash.emplace(std::move(s));
      if (ownActor.running() and not m_HashingScheduled.exchange(true, std::memory_order_acq_rel))
        co_await FlushHashing();
      log::debug(logcat, "trigger hashing");
    });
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
        if (not co_await TryScheduleOnActor(ownActor))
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

  uint64_t
  LinkLayer::AllocateSessionKey() noexcept
  {
    return m_Crypto.nextSessionKey.fetch_add(1, std::memory_order_relaxed);
  }

  void
  LinkLayer::EraseSessionCrypto(uint64_t key)
  {
    m_Crypto.hash.EraseKey(key);
    m_Crypto.verify.EraseKey(key);
    m_Crypto.encrypt.EraseKey(key);
    m_Crypto.decrypt.EraseKey(key);
  }

  void
  LinkLayer::SubmitHash(
      std::shared_ptr<Session> session, uint64_t key, std::vector<HashRequest> requests)
  {
    if (requests.empty())
      return;
    auto& worker = Worker();
    if (not worker.running())
      return;
    const auto ticket = m_Crypto.hash.AllocateTicket(key);
    auto weak_link = weak_from_this();
    std::weak_ptr<Session> weak_session = std::move(session);
    worker.dispatch([weak_link = std::move(weak_link),
                     weak_session = std::move(weak_session),
                     key,
                     ticket,
                     requests = std::move(requests)]() mutable {
      auto link = weak_link.lock();
      if (not link)
        return;
      auto schedule = [&link]() { link->TriggerOrderedCryptoFlush(); };
      if (weak_session.expired())
      {
        link->m_Crypto.hash.Drop(key, ticket, schedule);
        return;
      }
      std::vector<HashedMessage> hashed;
      hashed.reserve(requests.size());
      auto* crypto = CryptoManager::instance();
      for (const auto& req : requests)
      {
        ShortHash digest{};
        crypto->shorthash(digest, std::span<const byte_t>{req.data});
        hashed.emplace_back(HashedMessage{.msgid = req.msgid, .digest = digest});
      }
      link->m_Crypto.hash.Complete(
          key,
          ticket,
          HashedMessageBatchEvent{.session = std::move(weak_session), .msgs = std::move(hashed)},
          schedule);
    });
  }

  void
  LinkLayer::SubmitVerify(
      std::shared_ptr<Session> session, uint64_t key, std::vector<VerifyRequest> requests)
  {
    if (requests.empty())
      return;
    auto& worker = Worker();
    if (not worker.running())
      return;
    const auto ticket = m_Crypto.verify.AllocateTicket(key);
    auto weak_link = weak_from_this();
    std::weak_ptr<Session> weak_session = std::move(session);
    worker.dispatch([weak_link = std::move(weak_link),
                     weak_session = std::move(weak_session),
                     key,
                     ticket,
                     requests = std::move(requests)]() mutable {
      auto link = weak_link.lock();
      if (not link)
        return;
      auto schedule = [&link]() { link->TriggerOrderedCryptoFlush(); };
      auto s = weak_session.lock();
      if (not s)
      {
        link->m_Crypto.verify.Drop(key, ticket, schedule);
        return;
      }
      std::vector<VerifiedMessage> verified;
      verified.reserve(requests.size());
      auto* crypto = CryptoManager::instance();
      for (auto& req : requests)
      {
        ShortHash computed{};
        crypto->shorthash(computed, std::span<const byte_t>{req.data});
        if (not llarp::ConstTimeEq(computed, req.expected))
        {
          log::warning(logcat, "hash mismatch for message {} from {}", req.msgid, s->m_RemoteAddr);
          continue;
        }
        verified.emplace_back(VerifiedMessage{.msgid = req.msgid, .data = std::move(req.data)});
      }
      if (verified.empty())
      {
        link->m_Crypto.verify.Drop(key, ticket, schedule);
        return;
      }
      link->m_Crypto.verify.Complete(
          key,
          ticket,
          VerifiedMessageBatchEvent{
              .session = std::move(weak_session), .msgs = std::move(verified)},
          schedule);
    });
  }

  void
  LinkLayer::SubmitEncrypt(
      std::shared_ptr<Session> session,
      uint64_t key,
      SharedSecret sessionKey,
      std::vector<ILinkSession::Packet_t> pkts)
  {
    if (pkts.empty())
      return;
    auto& worker = Worker();
    if (not worker.running())
      return;
    const auto ticket = m_Crypto.encrypt.AllocateTicket(key);
    auto weak_link = weak_from_this();
    std::weak_ptr<Session> weak_session = std::move(session);
    worker.dispatch([weak_link = std::move(weak_link),
                     weak_session = std::move(weak_session),
                     key,
                     ticket,
                     sessionKey,
                     pkts = std::move(pkts)]() mutable {
      auto link = weak_link.lock();
      if (not link)
        return;
      auto schedule = [&link]() { link->TriggerOrderedCryptoFlush(); };
      if (weak_session.expired())
      {
        link->m_Crypto.encrypt.Drop(key, ticket, schedule);
        return;
      }
      auto* crypto = CryptoManager::instance();
      for (auto& pkt : pkts)
      {
        if (pkt.size() < PacketOverhead)
          continue;
        TunnelNonce nonce{};
        std::ranges::copy(std::span{pkt.data() + HMACSIZE, nonce.size()}, nonce.begin());
        auto plain = std::span<byte_t>{pkt}.subspan(PacketOverhead);
        crypto->xchacha20(plain, sessionKey, nonce);
        auto macBuf = std::span<byte_t>{pkt.data() + HMACSIZE, pkt.size() - HMACSIZE};
        crypto->hmac(pkt.data(), macBuf, sessionKey);
      }
      link->m_Crypto.encrypt.Complete(
          key,
          ticket,
          EncryptedBatchEvent{.session = std::move(weak_session), .pkts = std::move(pkts)},
          schedule);
    });
  }

  void
  LinkLayer::SubmitDecrypt(
      std::shared_ptr<Session> session,
      uint64_t key,
      SharedSecret sessionKey,
      std::vector<ILinkSession::Packet_t> pkts,
      llarp_time_t now)
  {
    if (pkts.empty())
      return;
    auto& worker = Worker();
    if (not worker.running())
      return;
    const auto ticket = m_Crypto.decrypt.AllocateTicket(key);
    auto weak_link = weak_from_this();
    std::weak_ptr<Session> weak_session = std::move(session);
    worker.dispatch([weak_link = std::move(weak_link),
                     weak_session = std::move(weak_session),
                     key,
                     ticket,
                     sessionKey,
                     pkts = std::move(pkts),
                     now]() mutable {
      auto link = weak_link.lock();
      if (not link)
        return;
      auto schedule = [&link]() { link->TriggerOrderedCryptoFlush(); };
      auto s = weak_session.lock();
      if (not s)
      {
        link->m_Crypto.decrypt.Drop(key, ticket, schedule);
        return;
      }
      static constexpr size_t XMITOverhead =
          CommandOverhead + PacketOverhead + sizeof(uint16_t) + sizeof(uint64_t) + SHORTHASHSIZE;
      std::vector<Session::PlaintextEvent_t> events;
      events.reserve(pkts.size());
      for (auto& pkt : pkts)
      {
        if (not s->DecryptMessageInPlace(pkt, sessionKey, now))
        {
          log::error(logcat, "failed to decrypt session data from {}", s->m_RemoteAddr);
          continue;
        }
        if (pkt.size() < PacketOverhead + CommandOverhead)
        {
          log::error(logcat, "decrypted packet too short from {}", s->m_RemoteAddr);
          continue;
        }
        if (pkt[PacketOverhead] != llarp::constants::proto_version)
        {
          log::error(
              logcat,
              "protocol version mismatch {} != {}",
              static_cast<int>(pkt[PacketOverhead]),
              llarp::constants::proto_version);
          continue;
        }
        bool pre_verified = false;
        if (pkt[PacketOverhead + 1] == Command::eXMIT and pkt.size() >= XMITOverhead)
        {
          const auto* pos = pkt.data() + CommandOverhead + PacketOverhead;
          const auto sz = llarp::load_big_to_host<uint16_t>(pos);
          if (sz > 0 and sz <= FragmentSize and (pkt.size() - XMITOverhead) == sz)
          {
            const std::span<const byte_t, SHORTHASHSIZE> expected(
                pos + sizeof(uint16_t) + sizeof(uint64_t), SHORTHASHSIZE);
            const std::span<const byte_t> payload(pkt.data() + XMITOverhead, sz);
            ShortHash computed{};
            CryptoManager::instance()->shorthash(computed, payload);
            if (not llarp::ConstTimeEq(computed, expected))
            {
              log::warning(
                  logcat, "hash mismatch for single-fragment XMIT from {}", s->m_RemoteAddr);
              continue;
            }
            pre_verified = true;
          }
        }
        events.emplace_back(
            Session::PlaintextEvent_t{
                .seq = 0, .pkt = std::move(pkt), .pre_verified = pre_verified});
      }
      if (events.empty())
      {
        link->m_Crypto.decrypt.Drop(key, ticket, schedule);
        return;
      }
      link->m_Crypto.decrypt.Complete(
          key,
          ticket,
          DecryptedBatchEvent{.session = std::move(weak_session), .events = std::move(events)},
          schedule);
    });
  }

  void
  LinkLayer::TriggerOrderedCryptoFlush()
  {
    auto& ownActor = actor();
    if (not ownActor.running())
      return;
    m_Crypto.dirty.store(true, std::memory_order_release);
    if (not m_Crypto.flushScheduled.exchange(true, std::memory_order_seq_cst))
    {
      ownActor.dispatch([weak = weak_from_this()]() {
        if (auto self = weak.lock())
          return self->FlushOrderedCrypto();
        return runtime::make_ready_task();
      });
    }
  }

  runtime::Task<void>
  LinkLayer::FlushOrderedCrypto()
  {
    auto& ownActor = actor();
    using TimePoint = decltype(m_Crypto.hash)::TimePoint;
    auto mergeDeadline = [](std::optional<TimePoint>& dst, std::optional<TimePoint> candidate) {
      if (candidate and (not dst or *candidate < *dst))
        dst = candidate;
    };

    while (true)
    {
      m_Crypto.dirty.store(false, std::memory_order_release);
      m_Crypto.hash.CancelScheduledFlush();
      m_Crypto.verify.CancelScheduledFlush();
      m_Crypto.decrypt.CancelScheduledFlush();
      m_Crypto.encrypt.CancelScheduledFlush();

      std::optional<TimePoint> deadline;
      mergeDeadline(deadline, m_Crypto.hash.Drain([](HashedMessageBatchEvent&& ev) {
        if (auto s = ev.session.lock())
          s->OnMessagesHashed(ev.msgs);
      }));

      mergeDeadline(deadline, m_Crypto.verify.Drain([](VerifiedMessageBatchEvent&& ev) {
        if (auto s = ev.session.lock())
          s->OnMessagesVerified(std::move(ev.msgs));
      }));

      mergeDeadline(deadline, m_Crypto.decrypt.Drain([this](DecryptedBatchEvent&& ev) {
        auto s = ev.session.lock();
        if (not s or s->m_State == Session::State::Closed)
          return;
        bool pushed_any = false;
        for (auto& p : ev.events)
        {
          p.seq = m_Crypto.nextPlaintextSeq++;
          if (s->m_PlaintextRecv.tryPushBack(std::move(p)) == thread::QueueReturn::Success)
          {
            pushed_any = true;
          }
          else
          {
            s->m_Stats.totalDroppedRX.fetch_add(1, std::memory_order_relaxed);
            s->m_Stats.totalDroppedRXPackets.fetch_add(1, std::memory_order_relaxed);
          }
        }
        if (pushed_any)
        {
          s->m_PlaintextEmpty.clear(std::memory_order_release);
          WakeupPlaintext(s);
        }
      }));

      std::vector<EncryptedBatchEvent> toSend;
      mergeDeadline(deadline, m_Crypto.encrypt.Drain([&toSend](EncryptedBatchEvent&& ev) {
        toSend.emplace_back(std::move(ev));
      }));

      if (deadline and not m_Crypto.retryArmed and ownActor.running())
      {
        const auto now = decltype(m_Crypto.hash)::Clock::now();
        const auto delay = (*deadline > now)
            ? std::chrono::duration_cast<llarp_time_t>(*deadline - now) + 1ms
            : 1ms;
        m_Crypto.retryArmed = true;
        ownActor.dispatch([weak = weak_from_this(), delay]() {
          if (auto self = weak.lock())
            return self->RetryOrderedCryptoAfter(delay);
          return runtime::make_ready_task();
        });
      }

      for (auto& ev : toSend)
      {
        auto s = ev.session.lock();
        if (not s or ev.pkts.empty())
          continue;
        if (not ownActor.running())
          break;
        const bool ok = co_await s->SendMany_LL(ev.pkts);
        if (not ok)
        {
          s->m_Stats.totalDroppedTX.fetch_add(1, std::memory_order_relaxed);
          s->m_Stats.totalDroppedTXPackets.fetch_add(ev.pkts.size(), std::memory_order_relaxed);
          s->MarkBackpressured();
        }
        if (not co_await TryScheduleOnActor(ownActor))
          break;
      }

      if (not ownActor.running())
      {
        m_Crypto.flushScheduled.store(false, std::memory_order_seq_cst);
        co_return;
      }
      if (not m_Crypto.dirty.load(std::memory_order_acquire))
      {
        m_Crypto.flushScheduled.store(false, std::memory_order_seq_cst);
        if (not m_Crypto.dirty.load(std::memory_order_acquire)
            or m_Crypto.flushScheduled.exchange(true, std::memory_order_seq_cst))
          break;
      }
    }
  }

  runtime::Task<void>
  LinkLayer::RetryOrderedCryptoAfter(llarp_time_t delay)
  {
    auto& ownActor = actor();
    try
    {
      co_await Loop()->sleep(delay, ownActor);
    }
    catch (const runtime::ActorNotRunning&)
    {
      m_Crypto.retryArmed = false;
      co_return;
    }
    if (not ownActor.running())
    {
      m_Crypto.retryArmed = false;
      co_return;
    }
    m_Crypto.retryArmed = false;
    TriggerOrderedCryptoFlush();
  }

  runtime::Task<void>
  LinkLayer::HandleWakeupPlaintext()
  {
    auto& ownActor = actor();
    co_await ownActor.invoke([this, &ownActor]() -> runtime::Task<void> {
      while (auto maybe = m_PlaintextReady.tryPopFront())
      {
        if (auto session = maybe->lock())
        {
          session->ClearPlaintextQueued();
          co_await session->HandlePlaintext();
          if (not co_await TryScheduleOnActor(ownActor))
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
          if (not co_await TryScheduleOnActor(ownActor))
            co_return;
        }
      }
    });
  }

  size_t
  LinkLayer::SessionAddrHash::operator()(const std::shared_ptr<Session>& s) const
  {
    return hash(s);
  }

}  // namespace llarp::iwp
