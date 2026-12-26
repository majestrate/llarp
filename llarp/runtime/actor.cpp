#include <llarp/runtime/actor.hpp>

#include <llarp/util/logging.hpp>
#include <llarp/util/thread/threading.hpp>

#include <cassert>
#include <chrono>
#include <stdexcept>

namespace llarp::runtime
{
  static auto logcat = log::Cat("actor");

  Actor::Actor(std::chrono::microseconds wait_interval, size_t queue_size) : m_Queue{queue_size}
  {
    set_wait_interval(wait_interval);
  }

  Actor::~Actor()
  {
    stop();
  }

  void
  Actor::set_wait_interval(std::chrono::microseconds wait_interval) noexcept
  {
    const auto clamped =
        wait_interval > std::chrono::microseconds::zero() ? wait_interval : DefaultWaitInterval;
    m_WaitIntervalUs.store(clamped.count(), std::memory_order_release);
  }

  std::chrono::microseconds
  Actor::wait_interval() const noexcept
  {
    return std::chrono::microseconds{m_WaitIntervalUs.load(std::memory_order_acquire)};
  }

  bool
  Actor::running() const noexcept
  {
    return m_Running.load(std::memory_order_acquire);
  }

  bool
  Actor::started() const noexcept
  {
    return m_Started.load(std::memory_order_acquire);
  }

  bool
  Actor::on_actor() const noexcept
  {
    return m_ThreadId.load(std::memory_order_acquire) == std::this_thread::get_id();
  }

  bool
  Actor::ScheduleAwaiter::await_ready() const
  {
    actor.throw_if_not_running();
    return actor.on_actor();
  }

  bool
  Actor::ScheduleAwaiter::await_suspend(std::coroutine_handle<> handle) const noexcept
  {
    if (actor.try_post(handle))
      return true;
    if (actor.on_actor())
      return false;
    if (handle)
      handle.destroy();
    return true;
  }

  bool
  Actor::ScheduleAwaiter::await_resume() const noexcept
  {
    return actor.on_actor();
  }

  Actor::ScheduleAwaiter
  Actor::schedule() noexcept
  {
    return ScheduleAwaiter{*this};
  }

  bool
  Actor::DeferAwaiter::await_ready() const
  {
    actor.throw_if_not_running();
    return false;
  }

  bool
  Actor::DeferAwaiter::await_suspend(std::coroutine_handle<> handle) const noexcept
  {
    if (actor.try_post(handle))
      return true;
    if (actor.on_actor())
      return false;
    if (handle)
      handle.destroy();
    return true;
  }

  bool
  Actor::DeferAwaiter::await_resume() const noexcept
  {
    return actor.on_actor();
  }

  Actor::DeferAwaiter
  Actor::defer() noexcept
  {
    return DeferAwaiter{*this};
  }

  size_t
  Actor::active_tasks() const noexcept
  {
    return m_ActiveTasks->load(std::memory_order_acquire);
  }

  Actor::ActorScopeGuard::ActorScopeGuard(Actor& prev, Actor& curr)
      : m_PreviousActor(prev), m_CurrentActor(curr)
  {
    m_CurrentActor.dispatch(
        [actor = &m_CurrentActor]() noexcept -> Task<void> { co_await actor->schedule(); });
  }

  Actor::ActorScopeGuard::~ActorScopeGuard() noexcept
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

  Actor::ActorScopeGuard::
  operator bool() const noexcept
  {
    return m_CurrentActor.running();
  }

  Actor::ActorScopeGuard
  Actor::EnterScope(Actor& actor)
  {
    return ActorScopeGuard{*this, actor};
  }

  std::string
  Actor::name_copy() const
  {
    if (auto p = m_Name.load(std::memory_order_acquire); p and not p->empty())
      return *p;
    return "<unnamed>";
  }

  void
  Actor::start(std::string name)
  {
    if (m_Running.load(std::memory_order_acquire))
      return;
    m_Name.store(std::make_shared<const std::string>(std::move(name)), std::memory_order_release);
    m_Queue.enable();
    m_Started.store(true, std::memory_order_release);
    m_Running.store(true, std::memory_order_release);
    m_Thread = std::jthread([this] { run(); });
  }

  void
  Actor::start(std::string name, std::chrono::microseconds wait_interval)
  {
    set_wait_interval(wait_interval);
    start(std::move(name));
  }

  void
  Actor::stop()
  {
    if (not m_Running.exchange(false, std::memory_order_acq_rel) and not m_Thread.joinable())
      return;

    m_Queue.disable();
    bool joined = false;
    if (m_Thread.joinable())
    {
      if (m_Thread.get_id() == std::this_thread::get_id())
        m_Thread.detach();
      else
      {
        m_Thread.join();
        joined = true;
      }
    }
    if (joined)
    {
      m_ThreadId.store({}, std::memory_order_release);
      while (auto maybe = m_Queue.tryPopFront())
      {
        if (*maybe)
          maybe->resume();
      }
    }
  }

  void
  Actor::throw_if_not_running() const
  {
    if (running())
      return;
    throw ActorNotRunning{
        fmt::format("cannot schedule on actor that is not running ({})", name_copy())};
  }

  bool
  Actor::try_post(std::coroutine_handle<> handle)
  {
    if (not handle)
      return false;
    if (not running())
      return false;
    if (m_Queue.tryPushBack(handle) == thread::QueueReturn::Success)
      return true;
    // Blocking the actor thread on a full mailbox deadlocks; callers on the
    // actor may resume inline. Off-actor waiters block until space or disable.
    if (on_actor())
      return false;
    if (m_Queue.pushBack(handle) == thread::QueueReturn::Success)
      return true;
    const auto name = name_copy();
    log::error(logcat, "actor {} failed to queue coroutine", name);
    return false;
  }

  void
  Actor::spawn(Task<void> task, bool throw_on_failure)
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
    if (not try_post(h))
    {
      m_ActiveTasks->fetch_sub(1, std::memory_order_release);
      h.promise().owner_active.reset();
      h.destroy();
      if (throw_on_failure)
        throw std::runtime_error{fmt::format("actor {} failed to queue coroutine", name_copy())};
    }
  }

  void
  Actor::run()
  {
    const auto name = name_copy();
    m_ThreadId.store(std::this_thread::get_id(), std::memory_order_release);
    util::SetThreadName(name);
    log::info(logcat, "started actor {}", name);

    auto resume_coro = [&name](std::coroutine_handle<> handle) {
      assert(bool{handle});
      try
      {
        handle.resume();
      }
      catch (const std::exception& ex)
      {
        log::error(logcat, "actor {} coroutine threw: {}", name, ex.what());
      }
      catch (...)
      {
        log::error(logcat, "actor {} coroutine threw a non-standard exception", name);
      }
    };

    while (auto maybe = m_Queue.popFrontOrDisabled())
    {
      resume_coro(std::move(*maybe));
    }

    log::info(logcat, "stopped actor {}", name);
  }
}  // namespace llarp::runtime
