#pragma once

#include "task.hpp"

#include <llarp/util/thread/queue.hpp>

#include <atomic>
#include <chrono>
#include <coroutine>
#include <string>
#include <thread>
#include <type_traits>
#include <utility>

namespace llarp::runtime
{
  /// Single-threaded owner of a component's mutable state.
  ///
  /// Coroutines hop onto this actor with `co_await actor.schedule()`.
  /// If the actor has not been started, coroutines continue inline on the
  /// caller so unit tests keep their single-threaded behaviour.
  class Actor
  {
   public:
    static constexpr size_t DefaultQueueSize = 4096;
    static constexpr std::chrono::microseconds DefaultWaitInterval = std::chrono::milliseconds{50};

    explicit Actor(
        std::chrono::microseconds wait_interval = DefaultWaitInterval,
        size_t queue_size = DefaultQueueSize)
        : m_Queue{queue_size}
    {
      set_wait_interval(wait_interval);
    }
    Actor(const Actor&) = delete;
    Actor&
    operator=(const Actor&) = delete;

    ~Actor()
    {
      stop();
    }

    void
    start(std::string name);

    void
    start(std::string name, std::chrono::microseconds wait_interval);

    void
    stop();

    void
    set_wait_interval(std::chrono::microseconds wait_interval) noexcept
    {
      const auto clamped =
          wait_interval > std::chrono::microseconds::zero() ? wait_interval : DefaultWaitInterval;
      m_WaitIntervalUs.store(clamped.count(), std::memory_order_release);
    }

    std::chrono::microseconds
    wait_interval() const noexcept
    {
      return std::chrono::microseconds{m_WaitIntervalUs.load(std::memory_order_acquire)};
    }

    bool
    running() const noexcept
    {
      return m_Running.load(std::memory_order_acquire);
    }

    bool
    started() const noexcept
    {
      return m_Started.load(std::memory_order_acquire);
    }

    bool
    on_actor() const noexcept
    {
      return m_ThreadId.load(std::memory_order_acquire) == std::this_thread::get_id();
    }

    /// True if execution on the current thread is valid for this actor
    /// (either we are on the actor thread, or the actor was never started).
    bool
    can_run_here() const noexcept
    {
      return not started() or on_actor();
    }

    /// Resume a suspended coroutine on this actor; returns false if the actor is stopped.
    bool
    try_post(std::coroutine_handle<> handle) noexcept;

    /// Resume a suspended coroutine on this actor.
    void
    post(std::coroutine_handle<> handle);

    struct ScheduleAwaiter
    {
      Actor& actor;

      bool
      await_ready() const noexcept
      {
        return not actor.running() or actor.on_actor();
      }

      bool
      await_suspend(std::coroutine_handle<> handle) const noexcept
      {
        return actor.try_post(handle);
      }

      bool
      await_resume() const noexcept
      {
        return actor.can_run_here();
      }
    };

    /// Hop onto this actor if not already running on it.
    /// Evaluates to false if the actor was started and has already stopped.
    ScheduleAwaiter
    schedule() noexcept
    {
      return ScheduleAwaiter{*this};
    }

    struct DeferAwaiter
    {
      Actor& actor;

      bool
      await_ready() const noexcept
      {
        return not actor.running();
      }

      bool
      await_suspend(std::coroutine_handle<> handle) const noexcept
      {
        return actor.try_post(handle);
      }

      bool
      await_resume() const noexcept
      {
        return actor.can_run_here();
      }
    };

    /// Always queue onto the back of this actor's mailbox when running,
    /// avoiding re-entrancy when triggered from the actor itself.
    DeferAwaiter
    defer() noexcept
    {
      return DeferAwaiter{*this};
    }

   public:
    /// Hop onto this actor, run `fn`, and return its result.
    template <typename F>
    auto
    invoke(F fn)
    {
      using R = std::invoke_result_t<F>;
      if constexpr (is_task_v<R>)
      {
        return [](Actor& self, F f) -> R {
          if constexpr (std::is_same_v<std::remove_cvref_t<R>, Task<void>>)
          {
            if (not co_await self.schedule())
              co_return;
            co_await f();
          }
          else
          {
            if (not co_await self.schedule())
              co_return {};
            co_return co_await f();
          }
        }(*this, std::move(fn));
      }
      else
      {
        return [](Actor& self, F f) -> Task<R> {
          if constexpr (std::is_void_v<R>)
          {
            if (not co_await self.schedule())
              co_return;
            f();
            co_return;
          }
          else
          {
            if (not co_await self.schedule())
              co_return {};
            co_return f();
          }
        }(*this, std::move(fn));
      }
    }

    /// Run `fn` on this actor: inline if already on it (or never started),
    /// otherwise scheduled onto this actor. Does nothing if the actor has
    /// already stopped.
    template <typename F>
    void
    dispatch(F fn)
    {
      using R = std::invoke_result_t<F>;
      if constexpr (is_task_v<R>)
      {
        if (not can_run_here() and not running())
          return;
        if constexpr (std::is_same_v<std::remove_cvref_t<R>, Task<void>>)
          spawn(invoke(std::move(fn)));
        else
          spawn([](Actor& self, F f) -> Task<void> {
            if (not co_await self.schedule())
              co_return;
            (void)co_await f();
          }(*this, std::move(fn)));
      }
      else
      {
        if (can_run_here())
        {
          (void)fn();
          return;
        }
        if (not running())
          return;
        if constexpr (std::is_void_v<R>)
          spawn(invoke(std::move(fn)));
        else
          spawn([](Actor& self, F f) -> Task<void> {
            if (not co_await self.schedule())
              co_return;
            (void)f();
          }(*this, std::move(fn)));
      }
    }

    size_t
    active_tasks() const noexcept
    {
      return m_ActiveTasks->load(std::memory_order_acquire);
    }

   private:
    /// Take ownership of and launch a root Task<void> on this actor.
    void
    spawn(Task<void> task)
    {
      auto h = task.release();
      if (not h)
        return;
      if (can_run_here())
      {
        m_ActiveTasks->fetch_add(1, std::memory_order_relaxed);
        h.promise().owner_active = m_ActiveTasks;
        h.resume();
        return;
      }
      if (not running())
      {
        h.destroy();
        return;
      }
      m_ActiveTasks->fetch_add(1, std::memory_order_relaxed);
      h.promise().owner_active = m_ActiveTasks;
      if (not try_post(h))
      {
        m_ActiveTasks->fetch_sub(1, std::memory_order_release);
        h.promise().owner_active.reset();
        h.destroy();
      }
    }

    void
    run();

    std::string m_Name;
    std::thread m_Thread;
    std::atomic<bool> m_Started{false};
    std::atomic<bool> m_Running{false};
    std::atomic<std::thread::id> m_ThreadId{};
    std::atomic<std::chrono::microseconds::rep> m_WaitIntervalUs{DefaultWaitInterval.count()};
    thread::Queue<std::coroutine_handle<>> m_Queue;
    std::shared_ptr<std::atomic<size_t>> m_ActiveTasks = std::make_shared<std::atomic<size_t>>(0);
  };
}  // namespace llarp::runtime
