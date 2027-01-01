#include <llarp/iwp/worker.hpp>
#include <llarp/iwp/session.hpp>
#include <llarp/iwp/linklayer.hpp>
#include <llarp/constants/platform.hpp>
#include <llarp/crypto/crypto.hpp>
#include <llarp/ev/udp_handle.hpp>
#include <llarp/util/logging.hpp>
#include <llarp/util/mem.hpp>
#include <llarp/util/thread/queue.hpp>
#include <algorithm>
#include <array>

namespace llarp::iwp
{
  static auto logcat = log::Cat("iwp");

  void
  EncryptWorker::EnqueueDeferredTX(
      std::shared_ptr<Session> session, const EventLoop_ptr& loop, std::vector<Packet_t> pkts)
  {
    if (pkts.empty())
      return;
    const size_t pkt_count = pkts.size();
    if (not loop or not loop->running())
    {
      session->m_Stats.totalDroppedTX.fetch_add(1, std::memory_order_relaxed);
      session->m_Stats.totalDroppedTXPackets.fetch_add(pkt_count, std::memory_order_relaxed);
      session->MarkBackpressured();
      return;
    }
    session->m_DeferredUDPCount.fetch_add(1, std::memory_order_seq_cst);
    if (session->m_DeferredTX.tryPushBack(std::move(pkts)) != thread::QueueReturn::Success)
    {
      session->m_DeferredUDPCount.fetch_sub(1, std::memory_order_seq_cst);
      session->m_Stats.totalDroppedTX.fetch_add(1, std::memory_order_relaxed);
      session->m_Stats.totalDroppedTXPackets.fetch_add(pkt_count, std::memory_order_relaxed);
      session->MarkBackpressured();
      static std::atomic<uint64_t> drops{0};
      const auto n = drops.fetch_add(1, std::memory_order_relaxed) + 1;
      if (n == 1 or (n % 100) == 0)
        log::warning(
            logcat,
            "deferred udp tx queue full for {}, dropped batch of {} packets (total drops={})",
            session->m_RemoteAddr,
            pkt_count,
            n);
      return;
    }
    if (not session->m_DeferredDrainScheduled.exchange(true, std::memory_order_seq_cst))
    {
      auto linkWeak = session->m_Parent.weak_from_this();
      loop->spawn(DrainDeferredTXAsync(std::move(session), std::move(linkWeak), loop));
    }
  }

  runtime::Task<void>
  EncryptWorker::DrainDeferredTXAsync(
      std::shared_ptr<Session> session, std::weak_ptr<LinkLayer> linkWeak, EventLoop_ptr loop)
  {
    // EventLoop::spawn runs synchronously up to the first suspension on the caller thread;
    // always hop onto the event loop thread before draining or touching m_udp so deferred
    // batches remain strictly FIFO.
    co_await loop->schedule();
    while (true)
    {
      while (auto maybe = session->m_DeferredTX.tryPopFront())
      {
        auto link = linkWeak.lock();
        if (not loop->running() or not link)
        {
          session->m_Stats.totalDroppedTX.fetch_add(1, std::memory_order_relaxed);
          session->m_Stats.totalDroppedTXPackets.fetch_add(
              maybe->size(), std::memory_order_relaxed);
          session->MarkBackpressured();
          session->m_DeferredUDPCount.fetch_sub(1, std::memory_order_seq_cst);
          continue;
        }
        const bool ok = co_await session->SendMany_LL(*maybe);
        if (not ok)
        {
          session->m_Stats.totalDroppedTX.fetch_add(1, std::memory_order_relaxed);
          session->m_Stats.totalDroppedTXPackets.fetch_add(
              maybe->size(), std::memory_order_relaxed);
          session->MarkBackpressured();
        }
        session->m_DeferredUDPCount.fetch_sub(1, std::memory_order_seq_cst);
        if (not loop->inEventLoop() and loop->running())
          co_await loop->schedule();
      }
      session->m_DeferredDrainScheduled.store(false, std::memory_order_seq_cst);
      if (session->m_DeferredTX.empty()
          or session->m_DeferredDrainScheduled.exchange(true, std::memory_order_seq_cst))
      {
        co_return;
      }
    }
  }

  void
  EncryptWorker::ProcessHash(
      const std::weak_ptr<LinkLayer>& weak_link,
      std::weak_ptr<Session> weak_session,
      uint64_t key,
      thread::KeyedTicket ticket,
      const std::vector<HashRequest>& requests)
  {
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
        LinkLayer::HashedMessageBatchEvent{
            .session = std::move(weak_session), .msgs = std::move(hashed)},
        schedule);
  }

  void
  EncryptWorker::ProcessEncrypt(
      const std::weak_ptr<LinkLayer>& weak_link,
      std::weak_ptr<Session> weak_session,
      uint64_t key,
      thread::KeyedTicket ticket,
      const SharedSecret& sessionKey,
      std::vector<Packet_t> pkts)
  {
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
        LinkLayer::EncryptedBatchEvent{.session = std::move(weak_session), .pkts = std::move(pkts)},
        schedule);
  }

  void
  EncryptWorker::Work(size_t shard_idx)
  {
    util::SetThreadName("llarp-encrypt");
    auto& queue = *m_Shards[shard_idx];
    while (auto maybe = queue.popFrontOrDisabled())
    {
      std::visit(
          [](auto&& item) {
            using T = std::decay_t<decltype(item)>;
            if constexpr (std::is_same_v<T, PacketItem>)
            {
              if (auto session = item.session.lock())
                EncryptAndSendPackets(std::move(session), item.key, std::move(item.pkts));
            }
            else if constexpr (std::is_same_v<T, HashItem>)
            {
              ProcessHash(item.link, std::move(item.session), item.key, item.ticket, item.requests);
            }
            else if constexpr (std::is_same_v<T, EncryptItem>)
            {
              ProcessEncrypt(
                  item.link,
                  std::move(item.session),
                  item.key,
                  item.ticket,
                  item.sessionKey,
                  std::move(item.pkts));
            }
          },
          std::move(*maybe));
    }
  }

  void
  EncryptWorker::EncryptAndSendPackets(
      std::shared_ptr<Session> session, const SharedSecret& key, std::vector<Packet_t> pkts)
  {
    for (auto& pkt : pkts)
    {
      byte_t* ptr = pkt.data() + HMACSIZE;
      TunnelNonce nonce_ptr{};
      std::ranges::copy(std::span{ptr, nonce_ptr.size()}, nonce_ptr.begin());
      auto pktbuf = std::span<byte_t>{pkt}.subspan(PacketOverhead);
      CryptoManager::instance()->xchacha20(pktbuf, key, nonce_ptr);
      pktbuf = std::span<byte_t>{pkt.data() + HMACSIZE, pkt.size() - HMACSIZE};
      CryptoManager::instance()->hmac(pkt.data(), pktbuf, key);
    }

    SendEncryptedPackets(std::move(session), std::move(pkts));
  }

  void
  EncryptWorker::SendEncryptedPackets(std::shared_ptr<Session> session, std::vector<Packet_t> pkts)
  {
    if (pkts.empty())
      return;

    size_t total_bytes = 0;
    for (const auto& pkt : pkts)
      total_bytes += pkt.size();

    if constexpr (llarp::platform::is_linux)
    {
      if (session->m_DeferredUDPCount.load(std::memory_order_acquire) == 0)
      {
        std::array<std::span<const byte_t>, detail::udp_sendmmsg_batch_size> stack_spans;
        size_t total_sent = 0;
        bool had_error = false;
        bool would_block = false;
        bool unavailable = false;
        while (total_sent < pkts.size())
        {
          const size_t chunk = std::min(pkts.size() - total_sent, detail::udp_sendmmsg_batch_size);
          for (size_t i = 0; i < chunk; ++i)
            stack_spans[i] = pkts[total_sent + i];
          const auto maybe_res = session->m_Parent.TrySendUDPMMsg(
              session->m_RemoteAddr,
              std::span<const std::span<const byte_t>>{stack_spans.data(), chunk});
          if (not maybe_res)
          {
            unavailable = true;
            break;
          }
          const auto res = *maybe_res;
          total_sent += res.sent;
          if (res.error)
          {
            had_error = true;
            break;
          }
          if (res.would_block)
          {
            would_block = true;
            break;
          }
        }
        if (had_error)
        {
          // Count 1 dropped TX batch in totalDroppedTX to stay consistent with message-level
          // accounting in Session, while tracking exact UDP packet drops in
          // totalDroppedTXPackets.
          session->m_Stats.totalDroppedTX.fetch_add(1, std::memory_order_relaxed);
          session->m_Stats.totalDroppedTXPackets.fetch_add(
              pkts.size() - total_sent, std::memory_order_relaxed);
          session->MarkBackpressured();
          log::error(logcat, "could not send udp packets to {}", session->m_RemoteAddr);
          return;
        }
        if (not would_block and not unavailable)
        {
          session->m_LastTX.store(time_now_ms().count(), std::memory_order_relaxed);
          session->m_TXRate.fetch_add(total_bytes, std::memory_order_relaxed);
          return;
        }
        if (total_sent > 0)
        {
          size_t sent_bytes = 0;
          for (size_t i = 0; i < total_sent; ++i)
            sent_bytes += pkts[i].size();
          session->m_LastTX.store(time_now_ms().count(), std::memory_order_relaxed);
          session->m_TXRate.fetch_add(sent_bytes, std::memory_order_relaxed);
          pkts.erase(pkts.begin(), pkts.begin() + static_cast<std::ptrdiff_t>(total_sent));
        }
      }
    }

    if (not pkts.empty())
    {
      auto loop = session->m_Parent.Loop();
      EnqueueDeferredTX(std::move(session), std::move(loop), std::move(pkts));
    }
  }

  void
  EncryptWorker::Start(size_t threads)
  {
    if (m_NumShards.load(std::memory_order_acquire) != 0)
      return;
    if (threads == 0)
      threads = 1;
    m_Shards.reserve(threads);
    for (size_t i = 0; i < threads; ++i)
      m_Shards.emplace_back(std::make_unique<thread::Queue<WorkItem>>(worker_queue_size));
    m_NumShards.store(m_Shards.size(), std::memory_order_release);
    m_Threads.reserve(threads);
    for (size_t i = 0; i < threads; ++i)
      m_Threads.emplace_back([this, i]() { Work(i); });
  }

  bool
  EncryptWorker::Running() const noexcept
  {
    return m_NumShards.load(std::memory_order_acquire) != 0;
  }

  size_t
  EncryptWorker::SelectShard(const std::shared_ptr<Session>& session, size_t num_shards)
  {
    size_t shard = session->m_EncryptShard.load(std::memory_order_acquire);
    if (shard == Session::UnassignedShard)
    {
      const size_t assigned = m_NextShard.fetch_add(1, std::memory_order_relaxed) % num_shards;
      if (session->m_EncryptShard.compare_exchange_strong(
              shard, assigned, std::memory_order_acq_rel, std::memory_order_acquire))
        shard = assigned;
    }
    if (shard >= num_shards)
      shard %= num_shards;
    return shard;
  }

  void
  EncryptWorker::Enqueue(std::weak_ptr<Session> ptr, SharedSecret key, std::vector<Packet_t> pkts)
  {
    const size_t num_shards = m_NumShards.load(std::memory_order_acquire);
    if (pkts.empty() or num_shards == 0)
      return;
    auto session = ptr.lock();
    if (not session)
      return;
    auto& queue = *m_Shards[SelectShard(session, num_shards)];
    if (not queue.enabled())
      return;
    const size_t pkt_count = pkts.size();
    if (queue.tryPushBack(
            PacketItem{.session = std::move(ptr), .key = std::move(key), .pkts = std::move(pkts)})
        != thread::QueueReturn::Success)
    {
      session->m_Stats.totalDroppedTX.fetch_add(1, std::memory_order_relaxed);
      session->m_Stats.totalDroppedTXPackets.fetch_add(pkt_count, std::memory_order_relaxed);
      session->MarkBackpressured();
      static std::atomic<uint64_t> drops{0};
      const auto n = drops.fetch_add(1, std::memory_order_relaxed) + 1;
      if (n == 1 or (n % 100) == 0)
        log::warning(
            logcat,
            "encrypt worker queue full for {}, dropped batch of {} packets (total drops={})",
            session->m_RemoteAddr,
            pkt_count,
            n);
    }
  }

  bool
  EncryptWorker::EnqueueHash(
      std::weak_ptr<LinkLayer> link,
      std::weak_ptr<Session> ptr,
      uint64_t key,
      thread::KeyedTicket ticket,
      std::vector<HashRequest> requests)
  {
    const size_t num_shards = m_NumShards.load(std::memory_order_acquire);
    if (requests.empty() or num_shards == 0)
      return false;
    auto session = ptr.lock();
    if (not session)
      return false;
    auto& queue = *m_Shards[SelectShard(session, num_shards)];
    if (not queue.enabled())
      return false;
    if (queue.tryPushBack(
            HashItem{
                .link = std::move(link),
                .session = std::move(ptr),
                .key = key,
                .ticket = ticket,
                .requests = std::move(requests)})
        != thread::QueueReturn::Success)
    {
      static std::atomic<uint64_t> drops{0};
      const auto n = drops.fetch_add(1, std::memory_order_relaxed) + 1;
      if (n == 1 or (n % 100) == 0)
        log::warning(
            logcat,
            "hash worker queue full for {}, dropped hash batch (total drops={})",
            session->m_RemoteAddr,
            n);
      return false;
    }
    return true;
  }

  bool
  EncryptWorker::EnqueueEncrypt(
      std::weak_ptr<LinkLayer> link,
      std::weak_ptr<Session> ptr,
      uint64_t key,
      thread::KeyedTicket ticket,
      SharedSecret sessionKey,
      std::vector<Packet_t> pkts)
  {
    const size_t num_shards = m_NumShards.load(std::memory_order_acquire);
    if (pkts.empty() or num_shards == 0)
      return false;
    auto session = ptr.lock();
    if (not session)
      return false;
    auto& queue = *m_Shards[SelectShard(session, num_shards)];
    if (not queue.enabled())
      return false;
    const size_t pkt_count = pkts.size();
    if (queue.tryPushBack(
            EncryptItem{
                .link = std::move(link),
                .session = std::move(ptr),
                .key = key,
                .ticket = ticket,
                .sessionKey = sessionKey,
                .pkts = std::move(pkts)})
        != thread::QueueReturn::Success)
    {
      session->m_Stats.totalDroppedTX.fetch_add(1, std::memory_order_relaxed);
      session->m_Stats.totalDroppedTXPackets.fetch_add(pkt_count, std::memory_order_relaxed);
      session->MarkBackpressured();
      static std::atomic<uint64_t> drops{0};
      const auto n = drops.fetch_add(1, std::memory_order_relaxed) + 1;
      if (n == 1 or (n % 100) == 0)
        log::warning(
            logcat,
            "encrypt worker queue full for {}, dropped batch of {} packets (total drops={})",
            session->m_RemoteAddr,
            pkt_count,
            n);
      return false;
    }
    return true;
  }

  void
  EncryptWorker::Stop()
  {
    m_NumShards.store(0, std::memory_order_release);
    for (auto& shard : m_Shards)
      shard->disable();
    for (auto& th : m_Threads)
    {
      if (th.joinable())
        th.join();
    }
    m_Threads.clear();
    for (auto& shard : m_Shards)
    {
      while (shard->tryPopFront().has_value())
      {
      }
    }
    m_Shards.clear();
  }

  EncryptWorker::~EncryptWorker()
  {
    Stop();
  }

  void
  DecryptWorker::ProcessVerify(
      const std::weak_ptr<LinkLayer>& weak_link,
      std::weak_ptr<Session> weak_session,
      uint64_t key,
      thread::KeyedTicket ticket,
      std::vector<VerifyRequest> requests)
  {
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
        LinkLayer::VerifiedMessageBatchEvent{
            .session = std::move(weak_session), .msgs = std::move(verified)},
        schedule);
  }

  void
  DecryptWorker::ProcessDecrypt(
      const std::weak_ptr<LinkLayer>& weak_link,
      std::weak_ptr<Session> weak_session,
      uint64_t key,
      thread::KeyedTicket ticket,
      const SharedSecret& sessionKey,
      std::vector<Packet_t> pkts,
      llarp_time_t now)
  {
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
      if (const auto res = s->DecryptMessageInPlace(pkt, sessionKey, now);
          res != Session::DecryptResult::Ok)
      {
        if (res != Session::DecryptResult::Replay)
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
            log::warning(logcat, "hash mismatch for single-fragment XMIT from {}", s->m_RemoteAddr);
            continue;
          }
          pre_verified = true;
        }
      }
      events.emplace_back(
          Session::PlaintextEvent_t{.seq = 0, .pkt = std::move(pkt), .pre_verified = pre_verified});
    }
    if (events.empty())
    {
      link->m_Crypto.decrypt.Drop(key, ticket, schedule);
      return;
    }
    link->m_Crypto.decrypt.Complete(
        key,
        ticket,
        LinkLayer::DecryptedBatchEvent{
            .session = std::move(weak_session), .events = std::move(events)},
        schedule);
  }

  void
  DecryptWorker::Work(size_t shard_idx)
  {
    util::SetThreadName("llarp-decrypt");
    auto& queue = *m_Shards[shard_idx];
    while (auto maybe = queue.popFrontOrDisabled())
    {
      std::visit(
          [](auto&& item) {
            using T = std::decay_t<decltype(item)>;
            if constexpr (std::is_same_v<T, PacketItem>)
            {
              auto session = item.session.lock();
              if (not session)
                return;

              bool decrypted_any = false;
              uint64_t seq = item.seq_base;
              const auto now = time_now_ms();
              static constexpr size_t XMITOverhead = CommandOverhead + PacketOverhead
                  + sizeof(uint16_t) + sizeof(uint64_t) + SHORTHASHSIZE;
              for (auto& pkt : item.pkts)
              {
                const auto cur_seq = seq++;
                if (const auto res = session->DecryptMessageInPlace(pkt, now);
                    res != Session::DecryptResult::Ok)
                {
                  if (res != Session::DecryptResult::Replay)
                    log::error(
                        logcat, "failed to decrypt session data from {}", session->m_RemoteAddr);
                  continue;
                }
                if (pkt.size() < PacketOverhead + CommandOverhead)
                {
                  log::error(logcat, "decrypted packet too short from {}", session->m_RemoteAddr);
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
                          logcat,
                          "hash mismatch for single-fragment XMIT from {}",
                          session->m_RemoteAddr);
                      continue;
                    }
                    pre_verified = true;
                  }
                }
                log::debug(logcat, "decrypted from {}", session->m_RemoteAddr);
                if (session->m_PlaintextRecv.tryPushBack(
                        Session::PlaintextEvent_t{
                            .seq = cur_seq, .pkt = std::move(pkt), .pre_verified = pre_verified})
                    == thread::QueueReturn::Success)
                {
                  decrypted_any = true;
                }
                else
                {
                  session->m_Stats.totalDroppedRX.fetch_add(1, std::memory_order_relaxed);
                  session->m_Stats.totalDroppedRXPackets.fetch_add(1, std::memory_order_relaxed);
                  static std::atomic<uint64_t> drops{0};
                  const auto n = drops.fetch_add(1, std::memory_order_relaxed) + 1;
                  if (n == 1 or (n % 100) == 0)
                    log::warning(
                        logcat,
                        "plaintext recv queue full for {}, dropped packet (total drops={})",
                        session->m_RemoteAddr,
                        n);
                }
              }
              if (decrypted_any)
              {
                session->m_PlaintextEmpty.clear(std::memory_order_release);
                session->m_Parent.WakeupPlaintext(session);
              }
            }
            else if constexpr (std::is_same_v<T, VerifyItem>)
            {
              ProcessVerify(
                  item.link,
                  std::move(item.session),
                  item.key,
                  item.ticket,
                  std::move(item.requests));
            }
            else if constexpr (std::is_same_v<T, DecryptItem>)
            {
              ProcessDecrypt(
                  item.link,
                  std::move(item.session),
                  item.key,
                  item.ticket,
                  item.sessionKey,
                  std::move(item.pkts),
                  item.now);
            }
          },
          std::move(*maybe));
    }
  }

  void
  DecryptWorker::Start(size_t threads)
  {
    if (m_NumShards.load(std::memory_order_acquire) != 0)
      return;
    if (threads == 0)
      threads = 1;
    m_Shards.reserve(threads);
    for (size_t i = 0; i < threads; ++i)
      m_Shards.emplace_back(std::make_unique<thread::Queue<WorkItem>>(worker_queue_size));
    m_NumShards.store(m_Shards.size(), std::memory_order_release);
    m_Threads.reserve(threads);
    for (size_t i = 0; i < threads; ++i)
      m_Threads.emplace_back([this, i]() { Work(i); });
  }

  bool
  DecryptWorker::Running() const noexcept
  {
    return m_NumShards.load(std::memory_order_acquire) != 0;
  }

  size_t
  DecryptWorker::SelectShard(const std::shared_ptr<Session>& session, size_t num_shards)
  {
    size_t shard = session->m_DecryptShard.load(std::memory_order_acquire);
    if (shard == Session::UnassignedShard)
    {
      const size_t assigned = m_NextShard.fetch_add(1, std::memory_order_relaxed) % num_shards;
      if (session->m_DecryptShard.compare_exchange_strong(
              shard, assigned, std::memory_order_acq_rel, std::memory_order_acquire))
        shard = assigned;
    }
    if (shard >= num_shards)
      shard %= num_shards;
    return shard;
  }

  void
  DecryptWorker::Enqueue(std::weak_ptr<Session> ptr, std::vector<Packet_t> pkts)
  {
    const size_t num_shards = m_NumShards.load(std::memory_order_acquire);
    if (pkts.empty() or num_shards == 0)
      return;
    auto session = ptr.lock();
    if (not session)
      return;
    auto& queue = *m_Shards[SelectShard(session, num_shards)];
    if (not queue.enabled())
      return;
    const auto seq_base = m_Seq.fetch_add(pkts.size(), std::memory_order_relaxed);
    const size_t pkt_count = pkts.size();
    if (queue.tryPushBack(
            PacketItem{.session = std::move(ptr), .pkts = std::move(pkts), .seq_base = seq_base})
        != thread::QueueReturn::Success)
    {
      session->m_Stats.totalDroppedRX.fetch_add(1, std::memory_order_relaxed);
      session->m_Stats.totalDroppedRXPackets.fetch_add(pkt_count, std::memory_order_relaxed);
      static std::atomic<uint64_t> drops{0};
      const auto n = drops.fetch_add(1, std::memory_order_relaxed) + 1;
      if (n == 1 or (n % 100) == 0)
        log::warning(
            logcat,
            "decrypt worker queue full for {}, dropped batch of {} packets (total drops={})",
            session->m_RemoteAddr,
            pkt_count,
            n);
    }
  }

  bool
  DecryptWorker::EnqueueVerify(
      std::weak_ptr<LinkLayer> link,
      std::weak_ptr<Session> ptr,
      uint64_t key,
      thread::KeyedTicket ticket,
      std::vector<VerifyRequest> requests)
  {
    const size_t num_shards = m_NumShards.load(std::memory_order_acquire);
    if (requests.empty() or num_shards == 0)
      return false;
    auto session = ptr.lock();
    if (not session)
      return false;
    auto& queue = *m_Shards[SelectShard(session, num_shards)];
    if (not queue.enabled())
      return false;
    if (queue.tryPushBack(
            VerifyItem{
                .link = std::move(link),
                .session = std::move(ptr),
                .key = key,
                .ticket = ticket,
                .requests = std::move(requests)})
        != thread::QueueReturn::Success)
    {
      static std::atomic<uint64_t> drops{0};
      const auto n = drops.fetch_add(1, std::memory_order_relaxed) + 1;
      if (n == 1 or (n % 100) == 0)
        log::warning(
            logcat,
            "verify worker queue full for {}, dropped verify batch (total drops={})",
            session->m_RemoteAddr,
            n);
      return false;
    }
    return true;
  }

  bool
  DecryptWorker::EnqueueDecrypt(
      std::weak_ptr<LinkLayer> link,
      std::weak_ptr<Session> ptr,
      uint64_t key,
      thread::KeyedTicket ticket,
      SharedSecret sessionKey,
      std::vector<Packet_t> pkts,
      llarp_time_t now)
  {
    const size_t num_shards = m_NumShards.load(std::memory_order_acquire);
    if (pkts.empty() or num_shards == 0)
      return false;
    auto session = ptr.lock();
    if (not session)
      return false;
    auto& queue = *m_Shards[SelectShard(session, num_shards)];
    if (not queue.enabled())
      return false;
    const size_t pkt_count = pkts.size();
    if (queue.tryPushBack(
            DecryptItem{
                .link = std::move(link),
                .session = std::move(ptr),
                .key = key,
                .ticket = ticket,
                .sessionKey = sessionKey,
                .pkts = std::move(pkts),
                .now = now})
        != thread::QueueReturn::Success)
    {
      session->m_Stats.totalDroppedRX.fetch_add(1, std::memory_order_relaxed);
      session->m_Stats.totalDroppedRXPackets.fetch_add(pkt_count, std::memory_order_relaxed);
      static std::atomic<uint64_t> drops{0};
      const auto n = drops.fetch_add(1, std::memory_order_relaxed) + 1;
      if (n == 1 or (n % 100) == 0)
        log::warning(
            logcat,
            "decrypt worker queue full for {}, dropped batch of {} packets (total drops={})",
            session->m_RemoteAddr,
            pkt_count,
            n);
      return false;
    }
    return true;
  }

  void
  DecryptWorker::Stop()
  {
    m_NumShards.store(0, std::memory_order_release);
    for (auto& shard : m_Shards)
      shard->disable();
    for (auto& th : m_Threads)
    {
      if (th.joinable())
        th.join();
    }
    m_Threads.clear();
    for (auto& shard : m_Shards)
    {
      while (shard->tryPopFront().has_value())
      {
      }
    }
    m_Shards.clear();
  }

  DecryptWorker::~DecryptWorker()
  {
    Stop();
  }

  bool
  Worker::Running() const noexcept
  {
    return m_Encrypt.Running() and m_Decrypt.Running();
  }

  void
  Worker::Encrypt(
      std::weak_ptr<Session> ptr, SharedSecret key, std::vector<EncryptWorker::Packet_t> pkts)
  {
    m_Encrypt.Enqueue(std::move(ptr), std::move(key), std::move(pkts));
  }

  bool
  Worker::Hash(
      std::weak_ptr<LinkLayer> link,
      std::weak_ptr<Session> ptr,
      uint64_t key,
      thread::KeyedTicket ticket,
      std::vector<HashRequest> requests)
  {
    return m_Encrypt.EnqueueHash(std::move(link), std::move(ptr), key, ticket, std::move(requests));
  }

  bool
  Worker::Verify(
      std::weak_ptr<LinkLayer> link,
      std::weak_ptr<Session> ptr,
      uint64_t key,
      thread::KeyedTicket ticket,
      std::vector<VerifyRequest> requests)
  {
    return m_Decrypt.EnqueueVerify(
        std::move(link), std::move(ptr), key, ticket, std::move(requests));
  }

  bool
  Worker::Encrypt(
      std::weak_ptr<LinkLayer> link,
      std::weak_ptr<Session> ptr,
      uint64_t key,
      thread::KeyedTicket ticket,
      SharedSecret sessionKey,
      std::vector<EncryptWorker::Packet_t> pkts)
  {
    return m_Encrypt.EnqueueEncrypt(
        std::move(link), std::move(ptr), key, ticket, std::move(sessionKey), std::move(pkts));
  }

  void
  Worker::Decrypt(std::weak_ptr<Session> ptr, std::vector<DecryptWorker::Packet_t> pkts)
  {
    m_Decrypt.Enqueue(std::move(ptr), std::move(pkts));
  }

  bool
  Worker::Decrypt(
      std::weak_ptr<LinkLayer> link,
      std::weak_ptr<Session> ptr,
      uint64_t key,
      thread::KeyedTicket ticket,
      SharedSecret sessionKey,
      std::vector<DecryptWorker::Packet_t> pkts,
      llarp_time_t now)
  {
    return m_Decrypt.EnqueueDecrypt(
        std::move(link), std::move(ptr), key, ticket, std::move(sessionKey), std::move(pkts), now);
  }

  void
  Worker::Start(size_t threads)
  {
    m_Encrypt.Start(threads);
    m_Decrypt.Start(threads);
  }

  void
  Worker::Stop()
  {
    m_Encrypt.Stop();
    m_Decrypt.Stop();
  }

}  // namespace llarp::iwp
