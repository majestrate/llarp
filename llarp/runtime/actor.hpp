#pragma once

#include "task.hpp"

#include <llarp/util/thread/queue.hpp>

#include <atomic>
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
    Actor() : m_Queue{DefaultQueueSize}
    {}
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
    stop();

    bool
    running() const noexcept
    {
      return m_Running.load(std::memory_order_acquire);
    }

    bool
    on_actor() const noexcept
    {
      return m_ThreadId.load(std::memory_order_acquire) == std::this_thread::get_id();
    }

    /// Resume a suspended coroutine on this actor.
    void
    post(std::coroutine_handle<> handle);

    struct ScheduleAwaiter
    {
      Actor* actor;

      bool
      await_ready() const noexcept
      {
        return actor == nullptr or not actor->running() or actor->on_actor();
      }

      void
      await_suspend(std::coroutine_handle<> handle) const
      {
        actor->post(handle);
      }

      void
      await_resume() const noexcept
      {}
    };

    /// Hop onto this actor if not already running on it.
    ScheduleAwaiter
    schedule() noexcept
    {
      return ScheduleAwaiter{this};
    }

    struct DeferAwaiter
    {
      Actor* actor;

      bool
      await_ready() const noexcept
      {
        return actor == nullptr or not actor->running();
      }

      void
      await_suspend(std::coroutine_handle<> handle) const
      {
        actor->post(handle);
      }

      void
      await_resume() const noexcept
      {}
    };

    /// Always queue onto the back of this actor's mailbox when running,
    /// avoiding re-entrancy when triggered from the actor itself.
    DeferAwaiter
    defer() noexcept
    {
      return DeferAwaiter{this};
    }

    /// Hop onto this actor, run `fn`, and return its result.
    template <typename F>
    Task<std::invoke_result_t<F>>
    invoke(F fn)
    {
      co_await schedule();
      if constexpr (std::is_void_v<std::invoke_result_t<F>>)
      {
        fn();
        co_return;
      }
      else
        co_return fn();
    }

   private:
    void
    run();

    static constexpr size_t DefaultQueueSize = 4096;

    std::string m_Name;
    std::thread m_Thread;
    std::atomic<bool> m_Running{false};
    std::atomic<std::thread::id> m_ThreadId{};
    thread::Queue<std::coroutine_handle<>> m_Queue;
  };
}  // namespace llarp::runtime
