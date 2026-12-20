#pragma once
#include <llarp/util/thread/queue.hpp>
#include <llarp/ev/ev.hpp>
#include <llarp/runtime/task.hpp>

#include <atomic>
#include <coroutine>
#include <memory>
#include <span>
#include <thread>

namespace llarp
{
  struct AbstractRouter;
}

namespace llarp::iwp
{
  static constexpr size_t worker_queue_size = 4096;

  struct Session;

  class EncryptWorker
  {
    std::vector<std::jthread> m_Threads;
    void
    Work();

   public:
    using Packet_t = std::vector<byte_t>;
    EncryptWorker() = default;
    ~EncryptWorker();

    void
    Start(size_t threads);

    runtime::Task<void>
    Submit(std::weak_ptr<Session>, std::vector<Packet_t>&);

   private:
    struct ScheduleAwaiter
    {
      EncryptWorker& worker;
      bool scheduled = false;

      bool
      await_ready() const noexcept
      {
        return not worker.m_SubmitQueue.enabled();
      }

      bool
      await_suspend(std::coroutine_handle<> h)
      {
        scheduled = true;
        if (worker.m_SubmitQueue.tryPushBack(std::move(h)) == thread::QueueReturn::Success)
          return true;
        scheduled = false;
        return false;
      }

      bool
      await_resume() const noexcept
      {
        return scheduled;
      }
    };

    ScheduleAwaiter
    Schedule()
    {
      return ScheduleAwaiter{*this};
    }

    thread::Queue<std::coroutine_handle<>> m_SubmitQueue{worker_queue_size};

    static runtime::Task<void>
    EncryptPackets(Session&, std::span<Packet_t>);
  };

  class DecryptWorker
  {
    std::vector<std::jthread> m_Threads;

    void
    Work();

   public:
    using Packet_t = std::vector<byte_t>;
    DecryptWorker() = default;
    ~DecryptWorker();

    void
    Start(size_t threads);

    runtime::Task<void>
    Submit(std::weak_ptr<Session>, std::vector<Packet_t>&);

   private:
    struct ScheduleAwaiter
    {
      DecryptWorker& worker;
      bool scheduled = false;

      bool
      await_ready() const noexcept
      {
        return not worker.m_SubmitQueue.enabled();
      }

      bool
      await_suspend(std::coroutine_handle<> h)
      {
        scheduled = true;
        if (worker.m_SubmitQueue.tryPushBack(std::move(h)) == thread::QueueReturn::Success)
          return true;
        scheduled = false;
        return false;
      }

      bool
      await_resume() const noexcept
      {
        return scheduled;
      }
    };

    ScheduleAwaiter
    Schedule()
    {
      return ScheduleAwaiter{*this};
    }

    using Event_t = std::pair<uint64_t, Packet_t>;
    thread::Queue<std::coroutine_handle<>> m_SubmitQueue{worker_queue_size};
    std::atomic<uint64_t> m_Seq{0};
  };

  class Worker
  {
    EncryptWorker m_Encrypt;
    DecryptWorker m_Decrypt;

   public:
    Worker() = default;
    ~Worker() = default;

    void
    Start(size_t threads);

    runtime::Task<void>
    Encrypt(std::weak_ptr<Session>, std::vector<EncryptWorker::Packet_t>&);

    runtime::Task<void>
    Decrypt(std::weak_ptr<Session>, std::vector<DecryptWorker::Packet_t>&);
  };

}  // namespace llarp::iwp
