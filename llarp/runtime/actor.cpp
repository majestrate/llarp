#include "actor.hpp"

#include <llarp/util/logging.hpp>
#include <llarp/util/thread/threading.hpp>

#include <chrono>
#include <stdexcept>

namespace llarp::runtime
{
  static auto logcat = log::Cat("actor");

  void
  Actor::start(std::string name)
  {
    if (m_Running.load(std::memory_order_acquire))
      return;
    m_Name = std::move(name);
    m_Queue.enable();
    m_Running.store(true, std::memory_order_release);
    m_Thread = std::thread([this] { run(); });
  }

  void
  Actor::stop()
  {
    if (not m_Running.exchange(false, std::memory_order_acq_rel) and not m_Thread.joinable())
      return;

    m_Queue.disable();
    if (m_Thread.joinable())
    {
      if (m_Thread.get_id() == std::this_thread::get_id())
        m_Thread.detach();
      else
        m_Thread.join();
    }
    m_ThreadId.store({}, std::memory_order_release);
  }

  void
  Actor::post(std::coroutine_handle<> handle)
  {
    if (not handle)
      return;
    if (not running())
      throw std::runtime_error{fmt::format("actor {} is not running", m_Name)};
    if (m_Queue.pushBack(handle) != thread::QueueReturn::Success)
    {
      log::error(logcat, "actor {} failed to queue coroutine", m_Name);
      throw std::runtime_error{fmt::format("actor {} failed to queue coroutine", m_Name)};
    }
  }

  void
  Actor::run()
  {
    m_ThreadId.store(std::this_thread::get_id(), std::memory_order_release);
    util::SetThreadName(m_Name);
    log::info(logcat, "started actor {}", m_Name);

    auto resume_coro = [this](std::coroutine_handle<> handle) {
      if (not handle)
        return;
      try
      {
        handle.resume();
      }
      catch (const std::exception& ex)
      {
        log::error(logcat, "actor {} coroutine threw: {}", m_Name, ex.what());
      }
      catch (...)
      {
        log::error(logcat, "actor {} coroutine threw a non-standard exception", m_Name);
      }
    };

    while (m_Queue.enabled())
    {
      auto maybe = m_Queue.popFrontWithTimeout(1s);
      if (not maybe)
        continue;
      resume_coro(*maybe);
    }

    while (auto maybe = m_Queue.tryPopFront())
      resume_coro(*maybe);

    log::info(logcat, "stopped actor {}", m_Name);
  }
}  // namespace llarp::runtime
