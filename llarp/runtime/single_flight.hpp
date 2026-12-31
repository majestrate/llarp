#pragma once

#include <llarp/runtime/actor.hpp>
#include <llarp/runtime/broadcast.hpp>
#include <llarp/runtime/waiter.hpp>

#include <coroutine>
#include <type_traits>
#include <unordered_map>
#include <utility>
#include <vector>

namespace llarp::runtime
{
  /// Coalesces concurrent coroutines waiting on the same key so only the first
  /// caller starts the underlying work, while completion resolves every waiter.
  template <typename Key, typename Value>
  class SingleFlight
  {
   public:
    using Resolver_t = Resolver<Value>;

   private:
    std::unordered_map<Key, std::vector<Resolver_t*>> m_Pending;

   public:
    bool
    contains(const Key& key) const
    {
      return m_Pending.find(key) != m_Pending.end();
    }

    /// Claim `key` without registering a waiter. Returns true if the caller is
    /// the initiator, or false if an entry for `key` is already in flight.
    bool
    try_begin(const Key& key)
    {
      return m_Pending.try_emplace(key).second;
    }

    /// Register `resolver` under `key`. Returns true if this caller is the
    /// first waiter for `key`.
    bool
    register_resolver(const Key& key, Resolver_t* resolver)
    {
      auto [itr, inserted] = m_Pending.try_emplace(key);
      itr->second.push_back(resolver);
      return inserted;
    }

    /// Remove a previously registered `resolver` from `key`, erasing `key` if empty.
    void
    unregister_resolver(const Key& key, Resolver_t* resolver) noexcept
    {
      if (auto itr = m_Pending.find(key); itr != m_Pending.end())
      {
        std::erase(itr->second, resolver);
        if (itr->second.empty())
          m_Pending.erase(itr);
      }
    }

    /// Return an awaitable that registers a stack-local `Resolver<Value>` under
    /// `key` and invokes `on_first()` when this caller is the first entry for `key`.
    template <typename StartFn>
    auto
    wait(Key key, StartFn&& on_first, Value default_status = {})
    {
      struct Awaiter
      {
        SingleFlight& owner;
        Key key;
        std::decay_t<StartFn> on_first;
        Resolver_t resolver{};

        bool
        await_ready() const noexcept
        {
          return false;
        }

        void
        await_suspend(std::coroutine_handle<> h)
        {
          resolver.handle = h;
          if (owner.register_resolver(key, &resolver))
          {
            try
            {
              on_first();
            }
            catch (...)
            {
              owner.unregister_resolver(key, &resolver);
              throw;
            }
          }
        }

        Value
        await_resume() noexcept(std::is_nothrow_move_constructible_v<Value>)
        {
          return std::move(resolver.status);
        }
      };

      return Awaiter{
          .owner = *this,
          .key = std::move(key),
          .on_first = std::forward<StartFn>(on_first),
          .resolver = {.status = std::move(default_status)}};
    }

    /// Extract all resolvers waiting on `key` (empty if none).
    std::vector<Resolver_t*>
    take(const Key& key)
    {
      std::vector<Resolver_t*> resolvers;
      if (auto itr = m_Pending.find(key); itr != m_Pending.end())
      {
        resolvers = std::move(itr->second);
        m_Pending.erase(itr);
      }
      return resolvers;
    }

    /// Extract every pending resolver across all keys.
    std::unordered_map<Key, std::vector<Resolver_t*>>
    take_all()
    {
      return std::exchange(m_Pending, {});
    }

    /// Resolve and clear all waiters for `key`.
    void
    resolve(const Key& key, const Value& value)
    {
      broadcast(take(key), value);
    }

    /// Resolve and clear all waiters for `key` on `actor`.
    void
    resolve(Actor& actor, const Key& key, const Value& value)
    {
      broadcast(actor, take(key), value);
    }

    /// Resolve and clear every waiter across all keys.
    void
    resolve_all(const Value& value)
    {
      for (auto& [key, resolvers] : take_all())
        broadcast(resolvers, value);
    }
  };
}  // namespace llarp::runtime
