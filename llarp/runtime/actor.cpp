#include <llarp/runtime/actor.hpp>

#include <llarp/util/logging.hpp>
#include <llarp/util/thread/threading.hpp>

#include <cassert>
#include <chrono>
#include <stdexcept>

namespace llarp::runtime
{
  static auto logcat = log::Cat("actor");

  void
  detail::log_unhandled_task_exception(std::exception_ptr ex) noexcept
  {
    if (not ex)
      return;
    try
    {
      try
      {
        std::rethrow_exception(std::move(ex));
      }
      catch (const std::exception& e)
      {
        log::error(logcat, "detached task threw unhandled exception: {}", e.what());
      }
      catch (...)
      {
        log::error(logcat, "detached task threw a non-standard unhandled exception");
      }
    }
    catch (...)  // NOLINT(bugprone-empty-catch)
    {
      // Logging itself failed; swallow to keep this helper strictly noexcept.
    }
  }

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
    return m_State->load(std::memory_order_acquire) == State::Running;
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

  void
  Actor::ScheduleAwaiter::await_suspend(std::coroutine_handle<> handle) const
  {
    actor.try_post(std::move(handle));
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
  Actor::SafeScheduleAwaiter::await_ready() const noexcept
  {
    return not actor.running() or actor.on_actor();
  }

  bool
  Actor::SafeScheduleAwaiter::await_suspend(std::coroutine_handle<> handle) const
  {
    try
    {
      actor.try_post(std::move(handle));
      return true;
    }
    catch (const ActorNotRunning&)
    {
      return false;
    }
  }

  bool
  Actor::SafeScheduleAwaiter::await_resume() const noexcept
  {
    return actor.on_actor();
  }

  Actor::SafeScheduleAwaiter
  Actor::try_schedule() noexcept
  {
    return SafeScheduleAwaiter{*this};
  }

  bool
  Actor::DeferAwaiter::await_ready() const
  {
    actor.throw_if_not_running();
    return false;
  }

  void
  Actor::DeferAwaiter::await_suspend(std::coroutine_handle<> handle) const
  {
    actor.try_post(std::move(handle));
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

  void
  Actor::resume_coro(const std::string& name, std::coroutine_handle<> handle) noexcept
  {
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
    auto state = m_State;
    auto expected = State::Stopped;
    if (not state->compare_exchange_strong(
            expected, State::Starting, std::memory_order_acq_rel, std::memory_order_acquire))
      return;

    m_Name.store(std::make_shared<const std::string>(std::move(name)), std::memory_order_release);
    m_Queue.enable();
    m_Started.store(true, std::memory_order_release);
    m_SelfStopped.store(false, std::memory_order_release);
    try
    {
      m_Thread = std::jthread([this, state] { run(state); });
    }
    catch (...)
    {
      m_Queue.disable();
      state->store(State::Stopped, std::memory_order_release);
      state->notify_all();
      throw;
    }
    state->store(State::Running, std::memory_order_release);
    state->notify_all();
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
    auto state = m_State;
    while (true)
    {
      auto cur = state->load(std::memory_order_acquire);
      if (cur == State::Stopped)
        return;
      if (cur == State::Starting)
      {
        state->wait(State::Starting, std::memory_order_acquire);
        continue;
      }
      if (cur == State::Stopping)
      {
        if (not on_actor())
          state->wait(State::Stopping, std::memory_order_acquire);
        return;
      }
      if (state->compare_exchange_weak(
              cur, State::Stopping, std::memory_order_acq_rel, std::memory_order_acquire))
        break;
    }

    m_Queue.disable();
    if (m_Thread.joinable())
    {
      if (m_Thread.get_id() == std::this_thread::get_id())
      {
        m_SelfStopped.store(true, std::memory_order_release);
        m_Thread.detach();
        return;
      }
      m_Thread.join();
    }

    m_ThreadId.store({}, std::memory_order_release);
    const auto name = name_copy();
    while (auto maybe = m_Queue.tryPopFront())
    {
      if (*maybe)
        resume_coro(name, std::move(*maybe));
    }
    m_SelfStopped.store(false, std::memory_order_release);
    state->store(State::Stopped, std::memory_order_release);
    state->notify_all();
  }

  void
  Actor::throw_if_not_running() const
  {
    if (running())
      return;
    throw ActorNotRunning{
        fmt::format("cannot schedule on actor that is not running ({})", name_copy())};
  }

  void
  Actor::try_post(std::coroutine_handle<> handle)
  {
    if (not handle)
      throw std::invalid_argument{
          fmt::format("cannot post empty coroutine to actor ({})", name_copy())};
    throw_if_not_running();
    const auto ret = m_Queue.tryPushBack(std::move(handle));
    if (ret == thread::QueueReturn::QueueDisabled)
    {
      throw ActorNotRunning{
          fmt::format("cannot schedule on actor that is not running ({})", name_copy())};
    }
    if (ret != thread::QueueReturn::Success)
    {
      const auto name = name_copy();
      log::error(logcat, "actor {} failed to queue coroutine", name);
      throw std::runtime_error{fmt::format("actor {} failed to queue coroutine", name)};
    }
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
  Actor::run(std::shared_ptr<std::atomic<State>> state)
  {
    struct SelfStopGuard
    {
      Actor& actor;
      std::shared_ptr<std::atomic<State>> state;

      ~SelfStopGuard() noexcept
      {
        if (actor.m_SelfStopped.exchange(false, std::memory_order_acq_rel))
        {
          actor.m_ThreadId.store({}, std::memory_order_release);
          // Release Actor waiters only after our last access to `actor`; `state`
          // stays alive via this local shared_ptr for notify_all().
          state->store(State::Stopped, std::memory_order_release);
          state->notify_all();
        }
      }
    } guard{.actor = *this, .state = std::move(state)};

    const auto name = name_copy();
    m_ThreadId.store(std::this_thread::get_id(), std::memory_order_release);
    util::SetThreadName(name);
    log::info(logcat, "started actor {}", name);

    while (auto maybe = m_Queue.popFrontOrDisabled())
    {
      resume_coro(name, std::move(*maybe));
    }

    log::info(logcat, "stopped actor {}", name);
  }
}  // namespace llarp::runtime
