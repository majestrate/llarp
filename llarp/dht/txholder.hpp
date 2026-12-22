#ifndef LLARP_DHT_TXHOLDER
#define LLARP_DHT_TXHOLDER

#include <llarp/dht/tx.hpp>
#include <llarp/dht/txowner.hpp>
#include <llarp/runtime/task.hpp>
#include <llarp/util/time.hpp>

#include <memory>
#include <unordered_map>
#include <vector>

namespace llarp::dht
{
  template <typename K, typename V>
  struct TXHolder
  {
    using TXPtr = std::shared_ptr<TX<K, V>>;
    // tx who are waiting for a reply for each key
    std::unordered_multimap<K, TXOwner> waiting;
    // tx timesouts by key
    std::unordered_map<K, llarp_time_t> timeouts;
    // maps remote peer with tx to handle reply from them
    std::unordered_map<TXOwner, TXPtr> tx;

    ~TXHolder()
    {
      auto pending = std::move(tx);
      tx.clear();
      waiting.clear();
      timeouts.clear();
      for (auto& [owner, t] : pending)
      {
        if (t)
          t->Cancel();
      }
    }

    const TX<K, V>*
    GetPendingLookupFrom(const TXOwner& owner) const;

    bool
    HasLookupFor(const K& target) const
    {
      return timeouts.find(target) != timeouts.end();
    }

    bool
    HasPendingLookupFrom(const TXOwner& owner) const
    {
      return GetPendingLookupFrom(owner) != nullptr;
    }

    runtime::Task<std::vector<V>>
    NewTX(TXOwner askpeer, TXOwner whoasked, K k, TXPtr t, llarp_time_t requestTimeoutMS = 15s);

    /// mark tx as not fond
    void
    NotFound(const TXOwner& from, const std::unique_ptr<Key_t>& next);

    void
    Found(const TXOwner& from, const K& k, const std::vector<V>& values)
    {
      Inform(from, k, values, true);
    }

    /// inform all watches for key of values found
    void
    Inform(
        TXOwner from,
        K key,
        std::vector<V> values,
        bool sendreply = false,
        bool removeTimeouts = true);

    void
    Expire(llarp_time_t now);
  };

  template <typename K, typename V>
  const TX<K, V>*
  TXHolder<K, V>::GetPendingLookupFrom(const TXOwner& owner) const
  {
    auto itr = tx.find(owner);
    if (itr == tx.end())
    {
      return nullptr;
    }

    return itr->second.get();
  }

  template <typename K, typename V>
  runtime::Task<std::vector<V>>
  TXHolder<K, V>::NewTX(
      TXOwner askpeer, TXOwner whoasked, K k, TXPtr t, llarp_time_t requestTimeoutMS)
  {
    (void)whoasked;
    tx.emplace(askpeer, t);
    auto count = waiting.count(k);
    waiting.emplace(k, askpeer);

    auto itr = timeouts.find(k);
    if (itr == timeouts.end())
    {
      timeouts.emplace(k, time_now_ms() + requestTimeoutMS);
    }
    co_return co_await t->Run(askpeer, count == 0);
  }

  template <typename K, typename V>
  void
  TXHolder<K, V>::NotFound(const TXOwner& from, const std::unique_ptr<Key_t>&)
  {
    auto txitr = tx.find(from);
    if (txitr == tx.end())
    {
      return;
    }
    Inform(from, txitr->second->target, {}, true, true);
  }

  template <typename K, typename V>
  void
  TXHolder<K, V>::Inform(
      TXOwner from, K key, std::vector<V> values, bool sendreply, bool removeTimeouts)
  {
    std::vector<TXPtr> completed;
    auto range = waiting.equal_range(key);
    auto itr = range.first;
    while (itr != range.second)
    {
      auto txitr = tx.find(itr->second);
      if (txitr != tx.end())
      {
        for (const auto& value : values)
        {
          txitr->second->OnFound(from.node, value);
        }
        if (sendreply)
        {
          completed.push_back(std::move(txitr->second));
          tx.erase(txitr);
        }
      }
      ++itr;
    }

    if (sendreply)
    {
      waiting.erase(key);
    }

    if (removeTimeouts)
    {
      timeouts.erase(key);
    }

    for (auto& t : completed)
    {
      t->Complete();
    }
  }

  template <typename K, typename V>
  void
  TXHolder<K, V>::Expire(llarp_time_t now)
  {
    std::vector<K> expired;
    auto itr = timeouts.begin();
    while (itr != timeouts.end())
    {
      if (now >= itr->second)
      {
        expired.push_back(itr->first);
        itr = timeouts.erase(itr);
      }
      else
      {
        ++itr;
      }
    }
    for (auto& key : expired)
    {
      Inform(TXOwner{}, std::move(key), {}, true, false);
    }
  }
}  // namespace llarp::dht

#endif
