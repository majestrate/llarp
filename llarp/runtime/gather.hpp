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
      std::atomic<bool> has_exception{false};
      std::exception_ptr exception{};
      Resolver<bool> resolver{};
      Result_t results{};
      size_t dispatched{0};
      Actor& actor;

      explicit GatherState(Actor& a) : actor{a}
      {}

      void
      capture_exception(std::exception_ptr ex) noexcept
      {
        if (not has_exception.exchange(true, std::memory_order_acq_rel))
          exception = std::move(ex);
      }

      static void
      arrive(std::shared_ptr<GatherState> self)
      {
        if (self->remaining.fetch_sub(1, std::memory_order_acq_rel) != 1)
          return;
        auto& ownActor = self->actor;
        if (ownActor.on_actor() or not ownActor.running())
        {
          self->resolver.Resolve(true);
          return;
        }
        struct ResumeGuard
        {
          std::shared_ptr<GatherState> st;
          bool resolved{false};

          explicit ResumeGuard(std::shared_ptr<GatherState> s) noexcept : st{std::move(s)}
          {}
          ResumeGuard(const ResumeGuard&) = delete;
          ResumeGuard&
          operator=(const ResumeGuard&) = delete;
          ResumeGuard(ResumeGuard&& other) noexcept
              : st{std::move(other.st)}, resolved{std::exchange(other.resolved, true)}
          {}
          ResumeGuard&
          operator=(ResumeGuard&&) = delete;

          ~ResumeGuard()
          {
            if (not resolved and st)
              st->resolver.Resolve(true);
          }
        };
        try
        {
          ownActor.dispatch([guard = ResumeGuard{std::move(self)}]() mutable {
            guard.resolved = true;
            guard.st->resolver.Resolve(true);
          });
        }
        catch (const ActorNotRunning&)
        {
          // ~ResumeGuard() resolves the waiter directly.
          return;
        }
      }
    };

    template <typename Range>
    struct GatherArriveGuard
    {
      std::shared_ptr<GatherState<Range>> st;

      explicit GatherArriveGuard(std::shared_ptr<GatherState<Range>> s) noexcept : st{std::move(s)}
      {}
      GatherArriveGuard(const GatherArriveGuard&) = delete;
      GatherArriveGuard&
      operator=(const GatherArriveGuard&) = delete;
      GatherArriveGuard(GatherArriveGuard&& other) noexcept : st{std::move(other.st)}
      {}
      GatherArriveGuard&
      operator=(GatherArriveGuard&&) = delete;

      ~GatherArriveGuard()
      {
        if (st)
          GatherState<Range>::arrive(std::move(st));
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
          state->actor.dispatch(
              [guard = GatherArriveGuard<Range>{state},
               t = std::move(task)]() mutable -> Task<void> {
                try
                {
                  co_await std::move(t);
                }
                catch (...)
                {
                  guard.st->capture_exception(std::current_exception());
                }
                (void)guard;
              });
          return true;
        }
        catch (const ActorNotRunning&)
        {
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
          state->actor.dispatch(
              [guard = GatherArriveGuard<Range>{state},
               t = std::move(task),
               i]() mutable -> Task<void> {
                try
                {
                  guard.st->results[i] = co_await std::move(t);
                }
                catch (...)
                {
                  guard.st->capture_exception(std::current_exception());
                }
              });
          ++state->dispatched;
          return true;
        }
        catch (const ActorNotRunning&)
        {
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
          state->actor.dispatch(
              [guard = GatherArriveGuard<Range>{state},
               t = std::move(task),
               &slot]() mutable -> Task<void> {
                try
                {
                  slot = co_await std::move(t);
                }
                catch (...)
                {
                  guard.st->capture_exception(std::current_exception());
                }
                (void)guard;
              });
          ++state->dispatched;
          return true;
        }
        catch (const ActorNotRunning&)
        {
          state->results.pop_back();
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
    if (state->exception)
      std::rethrow_exception(state->exception);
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
