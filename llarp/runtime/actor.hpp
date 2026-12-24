#pragma once

#include <llarp/runtime/task.hpp>

#include <llarp/util/thread/queue.hpp>

#include <atomic>
#include <chrono>
#include <coroutine>
#include <stdexcept>
#include <string>
#include <thread>
#include <type_traits>
#include <utility>

namespace llarp::runtime
{
  struct ActorNotRunning : std::runtime_error
  {
    using std::runtime_error::runtime_error;
  };

  /// Single-threaded owner of a component's mutable state.
  ///
  /// Coroutines hop onto this actor with `co_await actor.schedule()`.
  /// `schedule()` and `defer()` throw if the actor is not running.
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

    /// Queue a suspended coroutine onto this actor. Throws if the actor is not
    /// running or the mailbox rejects the handle.
    void
    try_post(std::coroutine_handle<> handle);

    struct ScheduleAwaiter
    {
      Actor& actor;

      bool
      await_ready() const
      {
        actor.throw_if_not_running();
        return actor.on_actor();
      }

      void
      await_suspend(std::coroutine_handle<> handle) const
      {
        actor.try_post(std::move(handle));
      }

      bool
      await_resume() const noexcept
      {
        return actor.on_actor();
      }
    };

    /// Hop onto this actor if not already running on it.
    /// Throws if the actor is not running. After an in-flight hop, evaluates
    /// to false if the actor stopped before resume.
    ScheduleAwaiter
    schedule() noexcept
    {
      return ScheduleAwaiter{*this};
    }

    struct DeferAwaiter
    {
      Actor& actor;

      bool
      await_ready() const
      {
        actor.throw_if_not_running();
        return false;
      }

      void
      await_suspend(std::coroutine_handle<> handle) const
      {
        actor.try_post(std::move(handle));
      }

      bool
      await_resume() const noexcept
      {
        return actor.on_actor();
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

    /// Run `fn` on this actor: inline if already on it, otherwise posted
    /// to the mailbox. Does nothing if the actor is not running.
    template <typename F>
    void
    dispatch(F fn)
    {
      using R = std::invoke_result_t<F>;
      if constexpr (is_task_v<R>)
      {
        if (not on_actor() and not running())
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
        if (on_actor())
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

    /// RAII scope wrapper for entering and exiting an actor's scope.
    struct ActorScopeGuard
    {
      Actor& m_PreviousActor;
      Actor& m_CurrentActor;
      ActorScopeGuard(Actor& prev, Actor& curr) : m_PreviousActor(prev), m_CurrentActor(curr)
      {
        m_CurrentActor.dispatch(
            [actor = &m_CurrentActor]() noexcept -> Task<void> { co_await actor->schedule(); });
      }

      ~ActorScopeGuard() noexcept
      {
        try
        {
          m_PreviousActor.dispatch(
              [actor = &m_PreviousActor]() noexcept -> Task<void> { co_await actor->schedule(); });
        }
        catch (...)
        {
          // destructor must not propagate exceptions during shutdown
        }
      }

      operator bool() const noexcept
      {
        return m_CurrentActor.running();
      }
    };

    ActorScopeGuard
    EnterScope(Actor& actor)
    {
      return ActorScopeGuard{*this, actor};
    }

   private:
    void
    throw_if_not_running() const;

    std::string
    name_copy() const;

    /// Take ownership of and launch a root Task<void> on this actor.
    /// When `throw_on_failure` is false, silently destroys the task if the actor
    /// stops or its queue rejects the post concurrently.
    void
    spawn(Task<void> task, bool throw_on_failure = false)
    {
      auto h = task.release();
      if (not h)
        return;
      if (on_actor())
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
      try
      {
        try_post(h);
      }
      catch (...)
      {
        m_ActiveTasks->fetch_sub(1, std::memory_order_release);
        h.promise().owner_active.reset();
        h.destroy();
        if (throw_on_failure)
          throw;
      }
    }

    void
    run();

    thread::Queue<std::coroutine_handle<>> m_Queue;
    std::atomic<std::shared_ptr<const std::string>> m_Name;
    std::shared_ptr<std::atomic<size_t>> m_ActiveTasks = std::make_shared<std::atomic<size_t>>(0);
    std::atomic<std::thread::id> m_ThreadId{};
    std::atomic<std::chrono::microseconds::rep> m_WaitIntervalUs{DefaultWaitInterval.count()};
    std::jthread m_Thread;
    std::atomic<bool> m_Started{false};
    std::atomic<bool> m_Running{false};
  };
}  // namespace llarp::runtime
