#pragma once

#include <cstddef>
#include <cstdint>
#include <vector>

namespace llarp::util
{
  /// Fixed-size RFC 6479-style sliding-window replay filter for monotonic 64-bit message IDs.
  ///
  /// Uses a ring of `NumWords` 64-bit words (default 1024 words = 8 KiB, window of 65,472 IDs),
  /// performing O(1) lookups and insertions with zero per-packet heap allocations and no periodic
  /// decay scan.
  class ReplayFilter
  {
    static constexpr size_t WordBits = 64;
    static constexpr unsigned WordShift = 6U;
    static constexpr uint64_t BitMask = WordBits - 1;

    static size_t
    NormalizeNumWords(size_t num_words) noexcept;

   public:
    static constexpr size_t DefaultNumWords = 1024;

    const size_t NumWords;
    const uint64_t WindowSize;

    explicit ReplayFilter(size_t num_words = DefaultNumWords);

    /// Returns true if `id` has already been seen or has fallen behind the sliding window.
    bool
    Contains(uint64_t id) const noexcept;

    /// Marks `id` as seen. Returns true if `id` was not previously seen (and within/ahead of the
    /// window), or false if `id` is a duplicate or behind the sliding window.
    bool
    Insert(uint64_t id) noexcept;

    void
    Clear() noexcept;

   private:
    const uint64_t m_WordMask;
    std::vector<uint64_t> m_Words;
    uint64_t m_Highest = 0;
    bool m_Initialized = false;
  };
}  // namespace llarp::util
