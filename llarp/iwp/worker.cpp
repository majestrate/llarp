#include <llarp/iwp/worker.hpp>
#include <llarp/iwp/session.hpp>
#include <llarp/iwp/linklayer.hpp>
#include <llarp/crypto/crypto.hpp>
#include <llarp/util/logging.hpp>
#include <algorithm>

namespace llarp::iwp
{
  static auto logcat = log::Cat("iwp");

  namespace
  {
    void
    drain_coro_queue(thread::Queue<std::coroutine_handle<>>& queue)
    {
      while (auto maybe = queue.tryPopFront())
      {
        if (*maybe)
          maybe->resume();
      }
    }
  }  // namespace

  void
  EncryptWorker::Work()
  {
    util::SetThreadName("llarp-encrypt");
    while (m_SubmitQueue.enabled())
    {
      auto maybe = m_SubmitQueue.popFrontWithTimeout(1s);
      if (not maybe)
        continue;
      if (*maybe)
        maybe->resume();
      drain_coro_queue(m_SubmitQueue);
    }
    drain_coro_queue(m_SubmitQueue);
  }

  runtime::Task<void>
  EncryptWorker::EncryptPackets(Session& session, std::span<Packet_t> pkts)
  {
    for (auto& pkt : pkts)
    {
      byte_t* ptr = pkt.data() + HMACSIZE;
      TunnelNonce nonce_ptr{};
      std::ranges::copy(std::span{ptr, nonce_ptr.size()}, nonce_ptr.begin());
      auto pktbuf = std::span<byte_t>{pkt}.subspan(PacketOverhead);
      CryptoManager::instance()->xchacha20(pktbuf, session.m_SessionKey, nonce_ptr);
      pktbuf = std::span<byte_t>{pkt.data() + HMACSIZE, pkt.size() - HMACSIZE};
      CryptoManager::instance()->hmac(pkt.data(), pktbuf, session.m_SessionKey);
    }
    co_await session.SendMany_LL(pkts);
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

  runtime::Task<void>
  EncryptWorker::Submit(std::weak_ptr<Session> ptr, std::vector<Packet_t>& pkts)
  {
    if (pkts.empty())
      co_return;
    if (not co_await Schedule())
      co_return;
    auto session = ptr.lock();
    if (not session)
      co_return;
    co_await EncryptPackets(*session, std::span<Packet_t>{pkts});
  }

  EncryptWorker::~EncryptWorker()
  {
    m_SubmitQueue.disable();
    for (auto& th : m_Threads)
      th.join();
    drain_coro_queue(m_SubmitQueue);
  }

  void
  DecryptWorker::Work()
  {
    util::SetThreadName("llarp-decrypt");
    while (m_SubmitQueue.enabled())
    {
      auto maybe = m_SubmitQueue.popFrontWithTimeout(1s);
      if (not maybe)
        continue;
      if (*maybe)
        maybe->resume();
      drain_coro_queue(m_SubmitQueue);
    }
    drain_coro_queue(m_SubmitQueue);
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

  runtime::Task<void>
  DecryptWorker::Submit(std::weak_ptr<Session> ptr, std::vector<Packet_t>& pkts)
  {
    if (pkts.empty())
      co_return;
    const auto seq_base = m_Seq.fetch_add(pkts.size(), std::memory_order_relaxed);
    if (not co_await Schedule())
      co_return;
    auto session = ptr.lock();
    if (not session)
      co_return;

    bool decrypted_any = false;
    uint64_t seq = seq_base;
    for (auto& pkt : pkts)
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

  DecryptWorker::~DecryptWorker()
  {
    m_SubmitQueue.disable();
    for (auto& th : m_Threads)
      th.join();
    drain_coro_queue(m_SubmitQueue);
  }

  runtime::Task<void>
  Worker::Encrypt(std::weak_ptr<Session> ptr, std::vector<EncryptWorker::Packet_t>& pkts)
  {
    co_await m_Encrypt.Submit(std::move(ptr), pkts);
  }

  runtime::Task<void>
  Worker::Decrypt(std::weak_ptr<Session> ptr, std::vector<DecryptWorker::Packet_t>& pkts)
  {
    co_await m_Decrypt.Submit(std::move(ptr), pkts);
  }

  void
  Worker::Start(size_t threads)
  {
    m_Encrypt.Start(threads);
    m_Decrypt.Start(threads);
  }

}  // namespace llarp::iwp
