#include <llarp/runtime/completion_promise.hpp>

#include <utility>

namespace llarp::runtime
{
  void
  CompletionPromise::Future::complete(bool result) noexcept
  {
    ok.store(result, std::memory_order_release);
    done.store(true, std::memory_order_release);
    done.notify_all();
  }

  bool
  CompletionPromise::Future::wait() const noexcept
  {
    done.wait(false, std::memory_order_acquire);
    return ok.load(std::memory_order_acquire);
  }

  CompletionPromise::CompletionPromise(std::shared_ptr<Future> s) noexcept : m_future{std::move(s)}
  {}

  CompletionPromise::CompletionPromise(CompletionPromise&& other) noexcept
      : m_future{std::exchange(other.m_future, nullptr)}
  {}

  CompletionPromise&
  CompletionPromise::operator=(CompletionPromise&& other) noexcept
  {
    if (this != &other)
    {
      finish(false);
      m_future = std::exchange(other.m_future, nullptr);
    }
    return *this;
  }

  CompletionPromise::~CompletionPromise() noexcept
  {
    finish(false);
  }

  void
  CompletionPromise::finish(bool result) noexcept
  {
    if (auto s = std::exchange(m_future, nullptr))
      s->complete(result);
  }
}  // namespace llarp::runtime
