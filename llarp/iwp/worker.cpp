#include <llarp/iwp/worker.hpp>
#include <llarp/iwp/session.hpp>
#include <llarp/iwp/linklayer.hpp>
#include <llarp/constants/platform.hpp>
#include <llarp/crypto/crypto.hpp>
#include <llarp/ev/udp_handle.hpp>
#include <llarp/util/logging.hpp>
#include <algorithm>

namespace llarp::iwp
{
  static auto logcat = log::Cat("iwp");

  namespace
  {
    runtime::Task<void>
    SendRemainingAsync(std::shared_ptr<Session> session, std::vector<EncryptWorker::Packet_t> pkts)
    {
      co_await session->SendMany_LL(pkts);
    }
  }  // namespace

  void
  EncryptWorker::Work()
  {
    util::SetThreadName("llarp-encrypt");
    while (auto maybe = m_WorkQueue.popFrontOrDisabled())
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
      if (auto maybe_fd = session->m_Parent->GetUDPFD())
      {
        std::vector<std::span<const byte_t>> spans;
        spans.reserve(pkts.size());
        for (const auto& pkt : pkts)
          spans.emplace_back(pkt);
        const auto res = detail::udp_sendmmsg(*maybe_fd, session->m_RemoteAddr, spans);
        if (res.error)
        {
          log::error(logcat, "could not send udp packets to {}", session->m_RemoteAddr);
          return;
        }
        if (not res.would_block)
        {
          session->m_LastTX.store(time_now_ms().count(), std::memory_order_relaxed);
          session->m_TXRate.fetch_add(total_bytes, std::memory_order_relaxed);
          return;
        }
        if (res.sent > 0)
        {
          size_t sent_bytes = 0;
          for (size_t i = 0; i < res.sent; ++i)
            sent_bytes += pkts[i].size();
          session->m_LastTX.store(time_now_ms().count(), std::memory_order_relaxed);
          session->m_TXRate.fetch_add(sent_bytes, std::memory_order_relaxed);
          pkts.erase(pkts.begin(), pkts.begin() + static_cast<std::ptrdiff_t>(res.sent));
        }
      }
    }

    if (not pkts.empty())
    {
      if (auto loop = session->m_Parent->Loop(); loop and loop->running())
        loop->spawn(SendRemainingAsync(std::move(session), std::move(pkts)));
    }
  }

  void
  EncryptWorker::Start(size_t threads)
  {
    if (threads == 0)
      threads = 1;
    while (threads > 0)
    {
      m_Threads.emplace_back([this]() { Work(); });
      --threads;
    }
  }

  void
  EncryptWorker::Enqueue(std::weak_ptr<Session> ptr, SharedSecret key, std::vector<Packet_t> pkts)
  {
    if (pkts.empty() or not m_WorkQueue.enabled())
      return;
    m_WorkQueue.tryPushBack(
        WorkItem{.session = std::move(ptr), .key = std::move(key), .pkts = std::move(pkts)});
  }

  EncryptWorker::~EncryptWorker()
  {
    m_WorkQueue.disable();
    for (auto& th : m_Threads)
      th.join();
    while (m_WorkQueue.tryPopFront().has_value())
    {
    }
  }

  void
  DecryptWorker::Work()
  {
    util::SetThreadName("llarp-decrypt");
    while (auto maybe = m_WorkQueue.popFrontOrDisabled())
    {
      auto session = maybe->session.lock();
      if (not session)
        continue;

      bool decrypted_any = false;
      uint64_t seq = maybe->seq_base;
      for (auto& pkt : maybe->pkts)
      {
        const auto cur_seq = seq++;
        if (not session->DecryptMessageInPlace(pkt))
        {
          log::error(logcat, "failed to decrypt session data from {}", session->m_RemoteAddr);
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
        log::debug(logcat, "decrypted from {}", session->m_RemoteAddr);
        session->m_PlaintextRecv.tryPushBack(Event_t{cur_seq, std::move(pkt)});
        decrypted_any = true;
      }
      if (decrypted_any)
      {
        session->m_PlaintextEmpty.clear();
        session->m_Parent->WakeupPlaintext();
      }
    }
  }

  void
  DecryptWorker::Start(size_t threads)
  {
    if (threads == 0)
      threads = 1;
    while (threads > 0)
    {
      m_Threads.emplace_back([this]() { Work(); });
      --threads;
    }
  }

  void
  DecryptWorker::Enqueue(std::weak_ptr<Session> ptr, std::vector<Packet_t> pkts)
  {
    if (pkts.empty() or not m_WorkQueue.enabled())
      return;
    const auto seq_base = m_Seq.fetch_add(pkts.size(), std::memory_order_relaxed);
    m_WorkQueue.tryPushBack(
        WorkItem{.session = std::move(ptr), .pkts = std::move(pkts), .seq_base = seq_base});
  }

  DecryptWorker::~DecryptWorker()
  {
    m_WorkQueue.disable();
    for (auto& th : m_Threads)
      th.join();
    while (m_WorkQueue.tryPopFront().has_value())
    {
    }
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

}  // namespace llarp::iwp
