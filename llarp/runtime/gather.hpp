#pragma once

#include <llarp/runtime/actor.hpp>
#include <llarp/runtime/task.hpp>
#include <llarp/runtime/waiter.hpp>

#include <atomic>
#include <cstddef>
#include <deque>
#include <exception>
#include <iterator>
#include <memory>
#include <ranges>
#include <type_traits>
#include <utility>
#include <vector>

namespace llarp::runtime
{
  namespace detail
  {
    template <typename>
    struct TaskValueType;

    template <typename T>
    struct TaskValueType<Task<T>>
    {
      using type = T;
    };

    template <typename Range>
    using RangeTaskValue_t = typename TaskValueType<std::ranges::range_value_t<Range>>::type;

    template <typename Range>
    struct GatherState
    {
      using T = RangeTaskValue_t<Range>;
      static constexpr bool is_void = std::is_void_v<T>;
      static constexpr bool is_sized = std::ranges::sized_range<Range>;
      using Result_t = std::conditional_t<
          is_void,
          std::byte,
          std::conditional_t<is_sized, std::vector<T>, std::deque<T>>>;

      std::atomic<size_t> remaining{1};
      Resolver<bool> resolver{};
      Result_t results{};
      size_t dispatched{0};
      Actor& actor;

      explicit GatherState(Actor& a) : actor{a}
      {}

      void
      arrive()
      {
        if (remaining.fetch_sub(1, std::memory_order_acq_rel) != 1)
          return;
        if (actor.on_actor() or not actor.running())
        {
          resolver.Resolve(true);
          return;
        }
        try
        {
          resolver.Resolve(actor, true);
        }
        catch (const ActorNotRunning&)
        {
          resolver.Resolve(true);
        }
      }
    };

    template <typename Range>
    struct GatherArriveGuard
    {
      std::shared_ptr<GatherState<Range>> st;
      ~GatherArriveGuard()
      {
        st->arrive();
      }
    };

    template <typename Range>
    struct GatherAwaiter
    {
      using State = GatherState<Range>;
      using T = RangeTaskValue_t<Range>;

      std::shared_ptr<State> state;
      Range tasks;

      bool
      await_ready() const noexcept
      {
        return false;
      }

      bool
      await_suspend(std::coroutine_handle<> h)
      {
        state->resolver.handle = h;
        if constexpr (not State::is_void and State::is_sized)
          state->results.resize(std::ranges::size(tasks));
        for (auto&& task : tasks)
        {
          state->remaining.fetch_add(1, std::memory_order_acq_rel);
          if (not dispatch_task(std::move(task)))
            break;
        }
        return state->remaining.fetch_sub(1, std::memory_order_acq_rel) != 1;
      }

      void
      await_resume() const noexcept
      {}

     private:
      bool
      dispatch_task(Task<T> task)
        requires(State::is_void)
      {
        try
        {
          state->actor.dispatch([st = state, t = std::move(task)]() mutable -> Task<void> {
            GatherArriveGuard<Range> guard{.st = st};
            try
            {
              co_await std::move(t);
            }
            catch (...)
            {
              log_unhandled_task_exception(std::current_exception());
            }
          });
          return true;
        }
        catch (const ActorNotRunning&)
        {
          state->remaining.fetch_sub(1, std::memory_order_acq_rel);
          return false;
        }
      }

      bool
      dispatch_task(Task<T> task)
        requires(not State::is_void and State::is_sized)
      {
        const size_t i = state->dispatched;
        try
        {
          state->actor.dispatch([st = state, t = std::move(task), i]() mutable -> Task<void> {
            GatherArriveGuard<Range> guard{.st = st};
            try
            {
              st->results[i] = co_await std::move(t);
            }
            catch (...)
            {
              log_unhandled_task_exception(std::current_exception());
            }
          });
          ++state->dispatched;
          return true;
        }
        catch (const ActorNotRunning&)
        {
          state->remaining.fetch_sub(1, std::memory_order_acq_rel);
          return false;
        }
      }

      bool
      dispatch_task(Task<T> task)
        requires(not State::is_void and not State::is_sized)
      {
        auto& slot = state->results.emplace_back();
        try
        {
          state->actor.dispatch([st = state, t = std::move(task), &slot]() mutable -> Task<void> {
            GatherArriveGuard<Range> guard{.st = st};
            try
            {
              slot = co_await std::move(t);
            }
            catch (...)
            {
              log_unhandled_task_exception(std::current_exception());
            }
          });
          ++state->dispatched;
          return true;
        }
        catch (const ActorNotRunning&)
        {
          state->results.pop_back();
          state->remaining.fetch_sub(1, std::memory_order_acq_rel);
          return false;
        }
      }
    };
  }  // namespace detail

  template <typename Range>
  concept TaskRange =
      std::ranges::input_range<Range> and requires { typename detail::RangeTaskValue_t<Range>; };

  template <TaskRange Range>
  using GatherResult_t = std::conditional_t<
      std::is_void_v<detail::RangeTaskValue_t<Range>>,
      void,
      std::vector<detail::RangeTaskValue_t<Range>>>;

  /// Run `tasks` concurrently on `actor`, suspending until every task finishes.
  /// Returns results in input order when `T` is non-void.
  template <TaskRange Range>
  Task<GatherResult_t<Range>>
  gather(Actor& actor, Range tasks)
  {
    using State = detail::GatherState<Range>;
    using T = typename State::T;
    auto state = std::make_shared<State>(actor);
    co_await detail::GatherAwaiter<Range>{.state = state, .tasks = std::move(tasks)};
    if constexpr (State::is_void)
    {
      co_return;
    }
    else if constexpr (State::is_sized)
    {
      state->results.resize(state->dispatched);
      co_return std::move(state->results);
    }
    else
    {
      co_return std::vector<T>(
          std::make_move_iterator(state->results.begin()),
          std::make_move_iterator(state->results.end()));
    }
  }
}  // namespace llarp::runtime
