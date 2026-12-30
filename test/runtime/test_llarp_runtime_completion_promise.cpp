#include <llarp/runtime/completion_promise.hpp>

#include <catch2/catch.hpp>

#include <atomic>
#include <chrono>
#include <memory>
#include <thread>
#include <utility>

using llarp::runtime::CompletionPromise;
using namespace std::chrono_literals;

TEST_CASE("CompletionPromise::Future completes and returns result", "[runtime][completion_promise]")
{
  SECTION("default complete sets true")
  {
    auto state = std::make_shared<CompletionPromise::Future>();
    CHECK_FALSE(state->done.load());
    state->complete();
    CHECK(state->done.load());
    CHECK(state->wait());
  }

  SECTION("complete(false) sets false")
  {
    auto state = std::make_shared<CompletionPromise::Future>();
    state->complete(false);
    CHECK(state->done.load());
    CHECK_FALSE(state->wait());
  }

  SECTION("wait blocks until another thread completes")
  {
    auto state = std::make_shared<CompletionPromise::Future>();
    std::atomic<bool> waiter_started{false};
    std::atomic<bool> waiter_finished{false};
    std::atomic<bool> waiter_result{false};

    std::jthread waiter([&] {
      waiter_started.store(true, std::memory_order_release);
      waiter_result.store(state->wait(), std::memory_order_release);
      waiter_finished.store(true, std::memory_order_release);
    });

    while (not waiter_started.load(std::memory_order_acquire))
      std::this_thread::yield();
    std::this_thread::sleep_for(5ms);
    CHECK_FALSE(waiter_finished.load(std::memory_order_acquire));

    state->complete(true);
    waiter.join();
    CHECK(waiter_finished.load(std::memory_order_acquire));
    CHECK(waiter_result.load(std::memory_order_acquire));
  }

  SECTION("complete wakes multiple waiters")
  {
    auto state = std::make_shared<CompletionPromise::Future>();
    std::atomic<int> woken{0};
    std::atomic<int> true_results{0};

    std::jthread w1([&] {
      if (state->wait())
        true_results.fetch_add(1, std::memory_order_relaxed);
      woken.fetch_add(1, std::memory_order_release);
    });
    std::jthread w2([&] {
      if (state->wait())
        true_results.fetch_add(1, std::memory_order_relaxed);
      woken.fetch_add(1, std::memory_order_release);
    });

    std::this_thread::sleep_for(5ms);
    state->complete(true);
    w1.join();
    w2.join();
    CHECK(woken.load(std::memory_order_acquire) == 2);
    CHECK(true_results.load(std::memory_order_relaxed) == 2);
  }
}

TEST_CASE("CompletionPromise RAII and move semantics", "[runtime][completion_promise]")
{
  SECTION("destructor completes with false if unfinished")
  {
    auto state = std::make_shared<CompletionPromise::Future>();
    {
      CompletionPromise promise{state};
      CHECK_FALSE(state->done.load());
    }
    CHECK(state->done.load());
    CHECK_FALSE(state->wait());
  }

  SECTION("explicit finish wins over destructor and subsequent finish calls")
  {
    auto state = std::make_shared<CompletionPromise::Future>();
    {
      CompletionPromise promise{state};
      promise.finish(true);
      promise.finish(false);
    }
    CHECK(state->done.load());
    CHECK(state->wait());
  }

  SECTION("move construction transfers ownership without prematurely completing")
  {
    struct TestCompletionPromise : CompletionPromise
    {
      using CompletionPromise::CompletionPromise;

      const std::shared_ptr<Future>&
      future() const noexcept
      {
        return m_future;
      }
    };

    auto state = std::make_shared<CompletionPromise::Future>();
    TestCompletionPromise moved_to{nullptr};
    {
      TestCompletionPromise original{state};
      TestCompletionPromise temp{std::move(original)};
      CHECK(original.future() == nullptr);
      CHECK(temp.future() == state);
      moved_to = std::move(temp);
      CHECK(temp.future() == nullptr);
    }
    CHECK_FALSE(state->done.load());
    moved_to.finish();
    CHECK(state->wait());
  }

  SECTION("move assignment finishes overwritten state with false")
  {
    auto state_a = std::make_shared<CompletionPromise::Future>();
    auto state_b = std::make_shared<CompletionPromise::Future>();
    {
      CompletionPromise promise_a{state_a};
      CompletionPromise promise_b{state_b};
      promise_a = std::move(promise_b);
      CHECK(state_a->done.load());
      CHECK_FALSE(state_a->wait());
      CHECK_FALSE(state_b->done.load());
      promise_a.finish(true);
    }
    CHECK(state_b->done.load());
    CHECK(state_b->wait());
  }

  SECTION("null CompletionPromise is safe to finish and destroy")
  {
    CompletionPromise promise{nullptr};
    promise.finish(true);
    promise.finish(false);
  }
}
