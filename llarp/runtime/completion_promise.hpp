#pragma once

#include <atomic>
#include <memory>

namespace llarp::runtime
{
  struct CompletionPromise
  {
    struct Future
    {
      std::atomic<bool> done{false};
      std::atomic<bool> ok{false};

      void
      complete(bool result = true) noexcept;

      bool
      wait() const noexcept;
    };

    explicit CompletionPromise(std::shared_ptr<Future> s) noexcept;
    CompletionPromise(const CompletionPromise&) = delete;
    CompletionPromise&
    operator=(const CompletionPromise&) = delete;
    CompletionPromise(CompletionPromise&& other) noexcept;
    CompletionPromise&
    operator=(CompletionPromise&& other) noexcept;
    ~CompletionPromise() noexcept;

    void
    finish(bool result = true) noexcept;

   protected:
    std::shared_ptr<Future> m_future;
  };

  using CompletionFuture = CompletionPromise::Future;
}  // namespace llarp::runtime
