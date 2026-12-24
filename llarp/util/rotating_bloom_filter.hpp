#pragma once

#include <llarp/util/time.hpp>

#include <cstddef>
#include <cstdint>
#include <vector>

namespace llarp::util
{
  /// Fixed-size 2-generation rotating Bloom filter for probabilistic replay filtering.
  ///
  /// Maintains two bitsets (`m_Current` and `m_Previous`), each of `NumWords` 64-bit words
  /// (`NumBits` bits). Lookups check both generations; insertions mark bits in `m_Current`.
  /// Rotating swaps `m_Current` into `m_Previous` and zeroes the new `m_Current`, giving a
  /// guaranteed `[RotateInterval, 2 * RotateInterval]` retention window with O(NumHashes)
  /// operations and zero per-packet heap allocations.
  ///
  /// Also rotates early once `m_CurrentCount >= MaxItems` so the false-positive rate stays
  /// bounded under high packet bursts.
  class RotatingBloomFilter
  {
    static constexpr size_t WordBits = 64;
    static constexpr unsigned WordShift = 6U;
    static constexpr uint64_t BitInWordMask = WordBits - 1;

    static size_t
    NormalizeNumWords(size_t num_words) noexcept;

    bool
    TestWords(const std::vector<uint64_t>& words, uint64_t h1, uint64_t h2) const noexcept;

    bool
    InsertIntoWords(std::vector<uint64_t>& words, uint64_t h1, uint64_t h2) const noexcept;

   public:
    static constexpr size_t DefaultNumWords = 16384;
    static constexpr size_t DefaultNumHashes = 6;
    static constexpr size_t DefaultMaxItems = 25'000;
    static constexpr llarp_time_t DefaultRotateInterval = 10s;

    const size_t NumWords;
    const size_t NumBits;
    const size_t NumHashes;
    const size_t MaxItems;
    const llarp_time_t RotateInterval;

    explicit RotatingBloomFilter(
        llarp_time_t rotate_interval = DefaultRotateInterval,
        size_t num_words = DefaultNumWords,
        size_t num_hashes = DefaultNumHashes,
        size_t max_items = DefaultMaxItems);

    /// Rotates generations based on `now`:
    /// - If at least `2 * RotateInterval` has elapsed, clears both generations.
    /// - If at least `RotateInterval` has elapsed, swaps `m_Current` into `m_Previous` and
    ///   clears the new `m_Current`.
    void
    MaybeRotate(llarp_time_t now) noexcept;

    /// Returns true if `(h1, h2)` is probably present in either generation.
    bool
    Contains(uint64_t h1, uint64_t h2) const noexcept;

    /// Inserts `(h1, h2)` at timestamp `now`.
    /// Returns true if the item was not previously seen in either generation,
    /// or false if it was already present (replay or false positive).
    bool
    Insert(uint64_t h1, uint64_t h2, llarp_time_t now) noexcept;

    void
    Rotate(llarp_time_t now) noexcept;

    void
    Clear() noexcept;

    size_t
    CurrentCount() const noexcept;

   private:
    const uint64_t m_BitMask;
    std::vector<uint64_t> m_Current;
    std::vector<uint64_t> m_Previous;
    size_t m_CurrentCount = 0;
    llarp_time_t m_LastRotate = 0s;
    bool m_Initialized = false;
  };
}  // namespace llarp::util
