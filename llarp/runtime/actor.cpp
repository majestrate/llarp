#include <llarp/runtime/actor.hpp>

#include <llarp/util/logging.hpp>
#include <llarp/util/thread/threading.hpp>

#include <cassert>
#include <chrono>
#include <stdexcept>

namespace llarp::runtime
{
  static auto logcat = log::Cat("actor");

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

  void
  Actor::try_post(std::coroutine_handle<> handle)
  {
    if (not handle)
      throw std::invalid_argument{
          fmt::format("cannot post empty coroutine to actor ({})", name_copy())};
    throw_if_not_running();
    if (m_Queue.tryPushBack(std::move(handle)) != thread::QueueReturn::Success)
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
