#pragma once

#include <llarp/runtime/task.hpp>

#include <llarp/util/atomic_shared_ptr.hpp>
#include <llarp/util/thread/queue.hpp>

#include <atomic>
#include <chrono>
#include <coroutine>
#include <cstdint>
#include <memory>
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

    /// Queue a suspended coroutine onto this actor. Throws if the actor is not
    /// running or the mailbox rejects the handle.
    void
    try_post(std::coroutine_handle<> handle);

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
        if (not running())
          return;
        spawn([](Actor& self, F f) -> Task<void> {
          if (not self.on_actor() or not self.running())
            co_return;
          (void)f();
          co_return;
        }(*this, std::move(fn)));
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
