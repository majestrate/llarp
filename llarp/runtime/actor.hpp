#pragma once

#include <llarp/runtime/task.hpp>

#include <llarp/util/atomic_shared_ptr.hpp>
#include <llarp/util/thread/queue.hpp>

#include <atomic>
#include <chrono>
#include <coroutine>
#include <cstdint>
#include <exception>
#include <memory>
#include <optional>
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
  /// Coroutines hop onto this actor with `co_await actor.invoke(...)` or
  /// `co_await actor.invoke(resume_on, ...)`.
  /// `invoke()` and `defer()` throw `ActorNotRunning` if an actor is not running.
  class Actor
  {
   public:
    static constexpr size_t DefaultQueueSize = 4096;
    static constexpr std::chrono::microseconds DefaultWaitInterval = std::chrono::milliseconds{50};

    explicit Actor(
        std::chrono::microseconds wait_interval = DefaultWaitInterval,
        size_t queue_size = DefaultQueueSize);
    Actor(const Actor&) = delete;
    Actor&
    operator=(const Actor&) = delete;

    ~Actor();

    void
    start(std::string name);

    void
    start(std::string name, std::chrono::microseconds wait_interval);

    void
    stop();

    void
    set_wait_interval(std::chrono::microseconds wait_interval) noexcept;

    std::chrono::microseconds
    wait_interval() const noexcept;

    bool
    running() const noexcept;

    bool
    started() const noexcept;

    bool
    on_actor() const noexcept;

    struct DeferAwaiter
    {
      Actor& actor;

      bool
      await_ready() const;

      void
      await_suspend(std::coroutine_handle<> handle) const;

      bool
      await_resume() const noexcept;
    };

    /// Always queue onto the back of this actor's mailbox when running,
    /// avoiding re-entrancy when triggered from the actor itself.
    DeferAwaiter
    defer() noexcept;

   public:
    /// Hop onto this actor, run `fn`, and return its result.
    template <typename F>
    auto
    invoke(F&& fn)
    {
      return invoke(*this, std::forward<F>(fn));
    }

    /// Hop onto this actor, run `fn`, hop onto `resume_on`, and return its result.
    /// Throws `ActorNotRunning` immediately if either `*this` or `resume_on` is not running.
    template <typename F>
    auto
    invoke(Actor& resume_on, F&& fn)
    {
      throw_if_not_running();
      if (&resume_on != this)
        resume_on.throw_if_not_running();
      using Fn = std::decay_t<F>;
      using R = std::invoke_result_t<Fn&>;
      if constexpr (is_task_v<R>)
      {
        return [](Actor& self, Actor& resume_to, Fn f) -> R {
          if constexpr (std::is_same_v<std::remove_cvref_t<R>, Task<void>>)
          {
            if (not co_await self.try_schedule())
              co_return;
            std::exception_ptr ex;
            try
            {
              co_await f();
            }
            catch (...)
            {
              ex = std::current_exception();
            }
            (void)co_await resume_to.try_schedule();
            if (ex)
              std::rethrow_exception(ex);
          }
          else
          {
            if (not co_await self.try_schedule())
              co_return {};
            using Value_t = std::remove_cvref_t<decltype(std::declval<R>().await_resume())>;
            std::optional<Value_t> result;
            std::exception_ptr ex;
            try
            {
              result.emplace(co_await f());
            }
            catch (...)
            {
              ex = std::current_exception();
            }
            (void)co_await resume_to.try_schedule();
            if (ex)
              std::rethrow_exception(ex);
            co_return std::move(*result);
          }
        }(*this, resume_on, std::forward<F>(fn));
      }
      else
      {
        return [](Actor& self, Actor& resume_to, Fn f) -> Task<R> {
          if constexpr (std::is_void_v<R>)
          {
            if (not co_await self.try_schedule())
              co_return;
            std::exception_ptr ex;
            try
            {
              f();
            }
            catch (...)
            {
              ex = std::current_exception();
            }
            (void)co_await resume_to.try_schedule();
            if (ex)
              std::rethrow_exception(ex);
            co_return;
          }
          else
          {
            if (not co_await self.try_schedule())
              co_return {};
            std::optional<std::remove_cvref_t<R>> result;
            std::exception_ptr ex;
            try
            {
              result.emplace(f());
            }
            catch (...)
            {
              ex = std::current_exception();
            }
            (void)co_await resume_to.try_schedule();
            if (ex)
              std::rethrow_exception(ex);
            co_return std::move(*result);
          }
        }(*this, resume_on, std::forward<F>(fn));
      }
    }

    /// Run `fn` on this actor: inline if already on it, otherwise posted
    /// to the mailbox. Throws `ActorNotRunning` if the actor is not running.
    template <typename F>
    void
    dispatch(F fn)
    {
      throw_if_not_running();
      using R = std::invoke_result_t<F>;
      if constexpr (is_task_v<R>)
      {
        // `spawn()` either resumes inline on the actor thread or queues onto `m_Queue`.
        // During `Actor::stop()`, queued tasks are drained on the stopping thread where
        // `on_actor()` is false; exit quietly instead of throwing `ActorNotRunning`.
        spawn([](Actor& self, F f) -> Task<void> {
          if (not self.on_actor() or not self.running())
            co_return;
          if constexpr (std::is_same_v<std::remove_cvref_t<R>, Task<void>>)
            co_await f();
          else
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
        spawn([](Actor& self, F f) -> Task<void> {
          if (not self.on_actor() or not self.running())
            co_return;
          (void)f();
          co_return;
        }(*this, std::move(fn)));
      }
    }

    /// If this actor is running and `scheduled` transitions from false to true,
    /// dispatch `fn` on this actor. Resets `scheduled` to false if the actor
    /// stops before `fn` can be queued. Returns true if `fn` was scheduled.
    template <typename F>
    bool
    dispatch_once(std::atomic<bool>& scheduled, F&& fn)
    {
      if (not running())
        return false;
      if (scheduled.exchange(true, std::memory_order_seq_cst))
        return false;
      try
      {
        dispatch(std::forward<F>(fn));
        return true;
      }
      catch (const ActorNotRunning&)
      {
        scheduled.store(false, std::memory_order_seq_cst);
        return false;
      }
    }

    size_t
    active_tasks() const noexcept;

   private:
    enum class State : uint8_t
    {
      Stopped,
      Starting,
      Running,
      Stopping,
    };

    struct ScheduleAwaiter
    {
      Actor& actor;

      bool
      await_ready() const;

      void
      await_suspend(std::coroutine_handle<> handle) const;

      bool
      await_resume() const noexcept;
    };

    /// Hop onto this actor if not already running on it.
    /// Throws if the actor is not running. After an in-flight hop, evaluates
    /// to false if the actor stopped before resume.
    ScheduleAwaiter
    schedule() noexcept;

    struct SafeScheduleAwaiter
    {
      Actor& actor;

      bool
      await_ready() const noexcept;

      bool
      await_suspend(std::coroutine_handle<> handle) const;

      bool
      await_resume() const noexcept;
    };

    /// Hop onto this actor if running and not already on it.
    /// Never throws `ActorNotRunning`; evaluates to false if not running,
    /// if the hop fails because the actor stopped, or if drained on stop.
    SafeScheduleAwaiter
    try_schedule() noexcept;

    /// Queue a suspended coroutine onto this actor. Throws if the actor is not
    /// running or the mailbox rejects the handle.
    void
    try_post(std::coroutine_handle<> handle);

    static void
    resume_coro(const std::string& name, std::coroutine_handle<> handle) noexcept;

    void
    throw_if_not_running() const;

    std::string
    name_copy() const;

    /// Take ownership of and launch a root Task<void> on this actor.
    /// When `throw_on_failure` is false, silently destroys the task if the actor
    /// stops or its queue rejects the post concurrently.
    void
    spawn(Task<void> task, bool throw_on_failure = false);

    void
    run(std::shared_ptr<std::atomic<State>> state);

    thread::Queue<std::coroutine_handle<>> m_Queue;
    util::AtomicSharedPtr<const std::string> m_Name;
    std::shared_ptr<std::atomic<size_t>> m_ActiveTasks = std::make_shared<std::atomic<size_t>>(0);
    std::shared_ptr<std::atomic<State>> m_State =
        std::make_shared<std::atomic<State>>(State::Stopped);
    std::atomic<std::thread::id> m_ThreadId{};
    std::atomic<std::chrono::microseconds::rep> m_WaitIntervalUs{DefaultWaitInterval.count()};
    std::jthread m_Thread;
    std::atomic<bool> m_Started{false};
    std::atomic<bool> m_SelfStopped{false};
  };
}  // namespace llarp::runtime
