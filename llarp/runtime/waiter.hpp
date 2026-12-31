#pragma once

#include <llarp/runtime/actor.hpp>

#include <coroutine>
#include <type_traits>
#include <utility>
#include <vector>

namespace llarp::runtime
{
  /// Minimal intrusive coroutine resolver storing a continuation handle and result value.
  template <typename T>
  struct Resolver
  {
    std::coroutine_handle<> handle{};
    T status{};

    void
    Resolve(T value) noexcept(std::is_nothrow_move_assignable_v<T>)
    {
      status = std::move(value);
      if (auto h = std::exchange(handle, {}))
        h.resume();
    }

    void
    Resolve(Actor& actor, T value)
    {
      struct ResolveGuard
      {
        Resolver* self;
        T value;
        bool resolved{false};

        ResolveGuard(Resolver* r, T v) : self{r}, value{std::move(v)}
        {}
        ResolveGuard(const ResolveGuard&) = delete;
        ResolveGuard&
        operator=(const ResolveGuard&) = delete;
        ResolveGuard(ResolveGuard&& other) noexcept(std::is_nothrow_move_constructible_v<T>)
            : self{other.self}
            , value{std::move(other.value)}
            , resolved{std::exchange(other.resolved, true)}
        {}
        ResolveGuard&
        operator=(ResolveGuard&&) = delete;

        ~ResolveGuard()
        {
          if (not resolved and self)
            self->Resolve(std::move(value));
        }
      };

      actor.dispatch([guard = ResolveGuard{this, std::move(value)}]() mutable {
        guard.resolved = true;
        guard.self->Resolve(std::move(guard.value));
      });
    }
  };

  /// Awaiter that registers a stack-local `Resolver<T>` into `resolvers` until resolved.
  template <typename T>
  struct Waiter
  {
    std::vector<Resolver<T>*>& resolvers;
    Resolver<T> resolver{};

    bool
    await_ready() const noexcept
    {
      return false;
    }

    void
    await_suspend(std::coroutine_handle<> h)
    {
      resolver.handle = h;
      resolvers.push_back(&resolver);
    }

    T
    await_resume() noexcept(std::is_nothrow_move_constructible_v<T>)
    {
      return std::move(resolver.status);
    }
  };
}  // namespace llarp::runtime
