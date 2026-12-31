#pragma once

#include <llarp/runtime/actor.hpp>
#include <llarp/runtime/waiter.hpp>

#include <ranges>
#include <type_traits>

namespace llarp::runtime
{
  namespace detail
  {
    template <typename>
    struct ResolverValueType;

    template <typename T>
    struct ResolverValueType<Resolver<T>*>
    {
      using type = T;
    };

    template <typename Range>
    using RangeResolverValue_t =
        typename ResolverValueType<std::remove_cvref_t<std::ranges::range_value_t<Range>>>::type;
  }  // namespace detail

  template <typename Range>
  concept ResolverRange = std::ranges::input_range<Range>
      and requires { typename detail::RangeResolverValue_t<Range>; };

  /// Resolve every non-null resolver in `resolvers` with a copy of `value`.
  template <ResolverRange Range, typename T = detail::RangeResolverValue_t<Range>>
  void
  broadcast(Range&& resolvers, const T& value)
  {
    for (auto* r : resolvers)
    {
      if (r)
        r->Resolve(value);
    }
  }

  /// Resolve every non-null resolver in `resolvers` on `actor` with a copy of `value`.
  /// Falls back to resolving directly if `actor` is not running or stops mid-broadcast.
  template <ResolverRange Range, typename T = detail::RangeResolverValue_t<Range>>
  void
  broadcast(Actor& actor, Range&& resolvers, const T& value)
  {
    for (auto* r : resolvers)
    {
      if (not r)
        continue;
      if (actor.running())
      {
        try
        {
          r->Resolve(actor, value);
          continue;
        }
        catch (const ActorNotRunning&)
        {
          // Fall through and resolve directly during shutdown.
          r->Resolve(value);
          continue;
        }
      }
      r->Resolve(value);
    }
  }
}  // namespace llarp::runtime
