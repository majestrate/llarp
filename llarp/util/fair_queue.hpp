#pragma once

#include <algorithm>
#include <cstddef>
#include <functional>
#include <type_traits>
#include <unordered_map>
#include <utility>
#include <vector>

namespace llarp::util
{
  /// Sort flow buckets deterministically by `keyLess`, rotate the starting offset using `cursor`
  /// (advancing `cursor` for the next drain), and invoke `stepFn(bucket)` once per bucket per
  /// round-robin pass until every bucket returns false.
  template <typename Bucket, typename KeyLess, typename StepFn>
  void
  DrainRoundRobinBuckets(
      std::vector<Bucket>& buckets, size_t& cursor, KeyLess&& keyLess, StepFn&& stepFn)
  {
    if (buckets.empty())
      return;
    if (buckets.size() > 1)
      std::ranges::sort(buckets, keyLess);

    const size_t start = cursor % buckets.size();
    ++cursor;

    bool remaining = true;
    while (remaining)
    {
      remaining = false;
      for (size_t i = 0; i < buckets.size(); ++i)
      {
        if (stepFn(buckets[(start + i) % buckets.size()]))
          remaining = true;
      }
    }
  }

  /// Group `items` by flow key (`keyFn`), stably sort each flow's items by `seqLess`, sort flows
  /// deterministically by `keyLess`, and interleave items round-robin across flows starting at
  /// `cursor % num_flows` (advancing `cursor`).
  ///
  /// Returning the interleaved vector lets both synchronous callers and coroutines (`co_await`)
  /// consume the fair ordering without duplicating round-robin state machines.
  template <typename T, typename KeyFn, typename SeqLess, typename KeyLess = std::less<>>
  std::vector<T>
  OrderRoundRobinByFlow(
      std::vector<T> items,
      size_t& cursor,
      KeyFn&& keyFn,
      SeqLess&& seqLess,
      KeyLess&& keyLess = {})
  {
    if (items.size() <= 1)
      return items;

    using Key = std::decay_t<decltype(keyFn(std::declval<const T&>()))>;
    std::unordered_map<Key, std::vector<T>> byFlow;
    for (auto& item : items)
    {
      const Key key = keyFn(item);
      byFlow[key].emplace_back(std::move(item));
    }

    struct Bucket
    {
      Key key{};
      std::vector<T> items;
      size_t idx{0};
    };

    std::vector<Bucket> buckets;
    buckets.reserve(byFlow.size());
    for (auto& [key, flowItems] : byFlow)
    {
      if (flowItems.size() > 1)
        std::ranges::stable_sort(flowItems, seqLess);
      buckets.push_back(Bucket{.key = key, .items = std::move(flowItems)});
    }

    std::vector<T> ordered;
    ordered.reserve(items.size());
    DrainRoundRobinBuckets(
        buckets,
        cursor,
        [&](const Bucket& a, const Bucket& b) { return keyLess(a.key, b.key); },
        [&](Bucket& bucket) {
          if (bucket.idx >= bucket.items.size())
            return false;
          ordered.emplace_back(std::move(bucket.items[bucket.idx++]));
          return bucket.idx < bucket.items.size();
        });
    return ordered;
  }
}  // namespace llarp::util
