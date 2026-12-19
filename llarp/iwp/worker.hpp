#pragma once
#include <llarp/util/thread/queue.hpp>
#include <llarp/ev/ev.hpp>
#include <llarp/runtime/task.hpp>

#include <atomic>
#include <concepts>
#include <coroutine>
#include <memory>
#include <ranges>
#include <span>
#include <thread>
#include <type_traits>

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

    friend Session;

   public:
    using Packet_t = std::vector<byte_t>;
    EncryptWorker() = default;
    ~EncryptWorker();

    void
    Start(size_t threads);

    runtime::Task<void>
    Submit(std::weak_ptr<Session>, Packet_t&);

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
        scheduled = worker.m_SubmitQueue.tryPushBack(h) == thread::QueueReturn::Success;
        return scheduled;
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
    EncryptPackets(Session*, std::span<Packet_t>);

    template <std::ranges::input_range Range>
      requires(
          not std::same_as<std::remove_cvref_t<Range>, std::span<Packet_t>>
          and std::same_as<std::ranges::range_reference_t<Range>, Packet_t&>)
    static runtime::Task<void>
    EncryptPackets(Session* session, Range&& pkts)
    {
      if constexpr (std::ranges::contiguous_range<Range>)
      {
        co_await EncryptPackets(session, std::span<Packet_t>{pkts});
      }
      else
      {
        for (auto& pkt : pkts)
          co_await EncryptPackets(session, std::span<Packet_t>{&pkt, 1});
      }
    }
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
    Submit(std::weak_ptr<Session>, Packet_t&);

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
        scheduled = worker.m_SubmitQueue.tryPushBack(h) == thread::QueueReturn::Success;
        return scheduled;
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
    Encrypt(std::weak_ptr<Session>, EncryptWorker::Packet_t&);

    runtime::Task<void>
    Decrypt(std::weak_ptr<Session>, DecryptWorker::Packet_t&);
  };

}  // namespace llarp::iwp
