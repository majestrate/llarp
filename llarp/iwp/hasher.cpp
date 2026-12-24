#include <llarp/util/alloc.h>
#include <llarp/iwp/hasher.hpp>

#include <llarp/crypto/crypto.hpp>
#include <llarp/util/logging.hpp>
#include <llarp/util/thread/threading.hpp>

namespace llarp::iwp
{
  static auto logcat = log::Cat("iwp");

  namespace
  {
    void
    drain_work_queue(thread::Queue<std::coroutine_handle<>>& work_q)
    {
      while (auto maybe = work_q.tryPopFront())
      {
        if (*maybe)
          maybe->resume();
      }
    }
  }  // namespace

  static void
  run_worker_thread(thread::Queue<std::coroutine_handle<>>& work_q)
  {
    util::SetThreadName("llarp-hasher");
    log::debug(logcat, "iwp work started");
    while (auto maybe = work_q.popFrontOrDisabled())
    {
      if (*maybe)
        maybe->resume();
    }
    log::debug(logcat, "iwp work ended");
  }

  Hasher::Hasher(EventLoop_ptr)
  {}

  Hasher::~Hasher()
  {
    stop();
  }

  void
  Hasher::start(size_t N_workers)
  {
    if (is_running())
      return;
    log::debug(logcat, "starting hasher with {} threads", N_workers);
    m_WorkQueue.enable();
    while (N_workers > 0)
    {
      m_Threads.emplace_back([this]() { run_worker_thread(m_WorkQueue); });
      N_workers--;
      log::debug(logcat, "started thread {}", N_workers);
    }
  }

  void
  Hasher::stop()
  {
    m_WorkQueue.disable();
    for (auto& thread : m_Threads)
    {
      if (thread.joinable())
        thread.join();
    }
    m_Threads.clear();
    drain_work_queue(m_WorkQueue);
  }

  bool
  Hasher::is_running() const
  {
    return not m_Threads.empty();
  }

  runtime::Task<void>
  Hasher::schedule()
  {
    struct WorkerAwaiter
    {
      Hasher& self;

      bool
      await_ready() const noexcept
      {
        return not self.is_running() or not self.m_WorkQueue.enabled();
      }

      bool
      await_suspend(std::coroutine_handle<> h) const
      {
        return self.m_WorkQueue.tryPushBack(std::move(h)) == thread::QueueReturn::Success;
      }

      void
      await_resume() const noexcept
      {}
    };
    co_await WorkerAwaiter{*this};
  }

  runtime::Task<bool>
  Hasher::async_verify_hash(const InboundMessage& msg)
  {
    co_await schedule();
    co_return msg.Verify();
  }

  runtime::Task<std::vector<std::pair<uint64_t, bool>>>
  Hasher::async_verify_many(std::vector<std::pair<uint64_t, InboundMessage>> msgs)
  {
    if (msgs.empty())
      co_return {};
    co_await schedule();
    std::vector<std::pair<uint64_t, bool>> results;
    results.reserve(msgs.size());
    for (const auto& [msgid, msg] : msgs)
    {
      results.emplace_back(msgid, msg.Verify());
    }
    co_return results;
  }

  runtime::Task<std::vector<OutboundMessage>>
  Hasher::async_hash_many(std::vector<OutboundMessage> msgs)
  {
    co_await schedule();
    auto* crypto = CryptoManager::instance();
    for (auto& msg : msgs)
    {
      crypto->shorthash(msg.m_Digest, std::span<const byte_t>{msg.data(), msg.size()});
    }
    co_return msgs;
  }

  bool
  Hasher::VerifyResult::operator>(const VerifyResult& other) const
  {
    return msgid > other.msgid;
  }

}  // namespace llarp::iwp
