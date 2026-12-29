#include <llarp/iwp/worker.hpp>
#include <llarp/iwp/session.hpp>
#include <llarp/iwp/linklayer.hpp>
#include <llarp/constants/platform.hpp>
#include <llarp/crypto/crypto.hpp>
#include <llarp/ev/udp_handle.hpp>
#include <llarp/util/logging.hpp>
#include <llarp/util/mem.hpp>
#include <algorithm>
#include <array>
#include <cstring>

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
      loop->spawn(DrainDeferredTXAsync(std::move(session), loop));
    }
  }

  runtime::Task<void>
  EncryptWorker::DrainDeferredTXAsync(std::shared_ptr<Session> session, EventLoop_ptr loop)
  {
    // EventLoop::spawn runs synchronously up to the first suspension on the caller thread;
    // always hop onto the event loop thread before draining or touching m_udp so deferred
    // batches remain strictly FIFO.
    co_await loop->schedule();
    while (true)
    {
      while (auto maybe = session->m_DeferredTX.tryPopFront())
      {
        if (not loop->running())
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
  EncryptWorker::Work(size_t shard_idx)
  {
    util::SetThreadName("llarp-encrypt");
    auto& queue = *m_Shards[shard_idx];
    while (auto maybe = queue.popFrontOrDisabled())
    {
      auto session = maybe->session.lock();
      if (not session)
        continue;
      EncryptAndSendPackets(std::move(session), maybe->key, std::move(maybe->pkts));
    }
  }

  void
  EncryptWorker::EncryptAndSendPackets(
      std::shared_ptr<Session> session, const SharedSecret& key, std::vector<Packet_t> pkts)
  {
    size_t total_bytes = 0;
    for (auto& pkt : pkts)
    {
      total_bytes += pkt.size();
      byte_t* ptr = pkt.data() + HMACSIZE;
      TunnelNonce nonce_ptr{};
      std::ranges::copy(std::span{ptr, nonce_ptr.size()}, nonce_ptr.begin());
      auto pktbuf = std::span<byte_t>{pkt}.subspan(PacketOverhead);
      CryptoManager::instance()->xchacha20(pktbuf, key, nonce_ptr);
      pktbuf = std::span<byte_t>{pkt.data() + HMACSIZE, pkt.size() - HMACSIZE};
      CryptoManager::instance()->hmac(pkt.data(), pktbuf, key);
    }

    if constexpr (llarp::platform::is_linux)
    {
      if (session->m_DeferredUDPCount.load(std::memory_order_acquire) == 0)
      {
        if (auto maybe_fd = session->m_Parent->GetUDPFD())
        {
          constexpr size_t StackSpans = 512;
          std::array<std::span<const byte_t>, StackSpans> stack_spans;
          size_t total_sent = 0;
          bool had_error = false;
          bool would_block = false;
          while (total_sent < pkts.size())
          {
            const size_t chunk = std::min(pkts.size() - total_sent, StackSpans);
            for (size_t i = 0; i < chunk; ++i)
              stack_spans[i] = pkts[total_sent + i];
            const auto res = detail::udp_sendmmsg(
                *maybe_fd,
                session->m_RemoteAddr,
                std::span<const std::span<const byte_t>>{stack_spans.data(), chunk});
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
                pkts.size(), std::memory_order_relaxed);
            session->MarkBackpressured();
            log::error(logcat, "could not send udp packets to {}", session->m_RemoteAddr);
            return;
          }
          if (not would_block)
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
    }

    if (not pkts.empty())
    {
      auto loop = session->m_Parent->Loop();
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

  void
  EncryptWorker::Enqueue(std::weak_ptr<Session> ptr, SharedSecret key, std::vector<Packet_t> pkts)
  {
    const size_t num_shards = m_NumShards.load(std::memory_order_acquire);
    if (pkts.empty() or num_shards == 0)
      return;
    auto session = ptr.lock();
    if (not session)
      return;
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
    auto& queue = *m_Shards[shard];
    if (not queue.enabled())
      return;
    const size_t pkt_count = pkts.size();
    if (queue.tryPushBack(
            WorkItem{.session = std::move(ptr), .key = std::move(key), .pkts = std::move(pkts)})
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
  DecryptWorker::Work(size_t shard_idx)
  {
    util::SetThreadName("llarp-decrypt");
    auto& queue = *m_Shards[shard_idx];
    while (auto maybe = queue.popFrontOrDisabled())
    {
      auto session = maybe->session.lock();
      if (not session)
        continue;

      bool decrypted_any = false;
      uint64_t seq = maybe->seq_base;
      const auto now = time_now_ms();
      static constexpr size_t XMITOverhead =
          CommandOverhead + PacketOverhead + sizeof(uint16_t) + sizeof(uint64_t) + SHORTHASHSIZE;
      for (auto& pkt : maybe->pkts)
      {
        const auto cur_seq = seq++;
        if (not session->DecryptMessageInPlace(pkt, now))
        {
          log::error(logcat, "failed to decrypt session data from {}", session->m_RemoteAddr);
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
                  logcat, "hash mismatch for single-fragment XMIT from {}", session->m_RemoteAddr);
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
        session->m_Parent->WakeupPlaintext(session);
      }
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

  void
  DecryptWorker::Enqueue(std::weak_ptr<Session> ptr, std::vector<Packet_t> pkts)
  {
    const size_t num_shards = m_NumShards.load(std::memory_order_acquire);
    if (pkts.empty() or num_shards == 0)
      return;
    auto session = ptr.lock();
    if (not session)
      return;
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
    auto& queue = *m_Shards[shard];
    if (not queue.enabled())
      return;
    const auto seq_base = m_Seq.fetch_add(pkts.size(), std::memory_order_relaxed);
    const size_t pkt_count = pkts.size();
    if (queue.tryPushBack(
            WorkItem{.session = std::move(ptr), .pkts = std::move(pkts), .seq_base = seq_base})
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

  void
  Worker::Encrypt(
      std::weak_ptr<Session> ptr, SharedSecret key, std::vector<EncryptWorker::Packet_t> pkts)
  {
    m_Encrypt.Enqueue(std::move(ptr), std::move(key), std::move(pkts));
  }

  void
  Worker::Decrypt(std::weak_ptr<Session> ptr, std::vector<DecryptWorker::Packet_t> pkts)
  {
    m_Decrypt.Enqueue(std::move(ptr), std::move(pkts));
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
