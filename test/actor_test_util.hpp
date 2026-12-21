#pragma once

#include <llarp/runtime/actor.hpp>
#include <llarp/runtime/task.hpp>

#include <future>
#include <type_traits>
#include <utility>

namespace llarp::test
{
  template <typename T>
  T
  run_on(runtime::Actor& actor, runtime::Task<T> work)
  {
    if (not actor.running())
      actor.start("test-actor");

    std::promise<T> done;
    actor.dispatch([&done, work = std::move(work)]() mutable -> runtime::Task<void> {
      try
      {
        if constexpr (std::is_void_v<T>)
        {
          co_await std::move(work);
          done.set_value();
        }
        else
        {
          done.set_value(co_await std::move(work));
        }
      }
      catch (...)
      {
        done.set_exception(std::current_exception());
      }
    });
    if constexpr (std::is_void_v<T>)
      done.get_future().get();
    else
      return done.get_future().get();
  }

  /// Wait until previously dispatched work on this actor has started.
  inline void
  wait_idle(runtime::Actor& actor)
  {
    run_on(actor, []() -> runtime::Task<void> { co_return; }());
  }

  /// Run a synchronous function on the actor thread and wait for it to finish.
  template <typename F>
  auto
  run_fn(runtime::Actor& actor, F fn)
  {
    using R = std::invoke_result_t<F>;
    if constexpr (std::is_void_v<R>)
    {
      run_on(
          actor, [](F f) -> runtime::Task<void> {
            f();
            co_return;
          }(std::move(fn)));
    }
    else
    {
      return run_on(
          actor, [](F f) -> runtime::Task<R> { co_return f(); }(std::move(fn)));
    }
  }
}  // namespace llarp::test
