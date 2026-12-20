#pragma once

#include <array>
#include <cstddef>
#include <cstdint>

namespace llarp::iwp
{
  /// Fixed-size RFC 6479-style sliding-window replay filter for monotonic 64-bit message IDs.
  ///
  /// Uses a ring of `NumWords` 64-bit words (default 1024 words = 8 KiB, window of 65,472 IDs),
  /// performing O(1) lookups and insertions with zero heap allocations and no periodic decay scan.
  template <size_t NumWords = 1024>
  class ReplayFilter
  {
    static_assert(
        NumWords >= 2 && (NumWords & (NumWords - 1)) == 0, "NumWords must be a power of two >= 2");

    static constexpr size_t WordBits = 64;
    static constexpr unsigned WordShift = 6U;
    static constexpr uint64_t WordMask = NumWords - 1;
    static constexpr uint64_t BitMask = WordBits - 1;

   public:
    static constexpr uint64_t WindowSize = (NumWords - 1) * WordBits;

    /// Returns true if `id` has already been seen or has fallen behind the sliding window.
    bool
    Contains(uint64_t id) const noexcept
    {
      if (not m_Initialized)
        return false;
      if (id > m_Highest)
        return false;
      if (m_Highest - id >= WindowSize)
        return true;
      const auto word = static_cast<size_t>((id >> WordShift) & WordMask);
      const auto bit = uint64_t{1} << (id & BitMask);
      return (m_Words[word] & bit) != 0;
    }

    /// Marks `id` as seen. Returns true if `id` was not previously seen (and within/ahead of the
    /// window), or false if `id` is a duplicate or behind the sliding window.
    bool
    Insert(uint64_t id) noexcept
    {
      if (not m_Initialized)
      {
        m_Initialized = true;
        m_Highest = id;
        m_Words[static_cast<size_t>((id >> WordShift) & WordMask)] = uint64_t{1} << (id & BitMask);
        return true;
      }

      if (id > m_Highest)
      {
        const uint64_t old_word = m_Highest >> WordShift;
        const uint64_t new_word = id >> WordShift;
        const uint64_t word_diff = new_word - old_word;
        if (word_diff >= NumWords)
        {
          m_Words.fill(0);
        }
        else
        {
          for (uint64_t i = 1; i <= word_diff; ++i)
            m_Words[static_cast<size_t>((old_word + i) & WordMask)] = 0;
        }
        m_Highest = id;
        m_Words[static_cast<size_t>(new_word & WordMask)] |= uint64_t{1} << (id & BitMask);
        return true;
      }

      if (m_Highest - id >= WindowSize)
        return false;

      const auto word = static_cast<size_t>((id >> WordShift) & WordMask);
      const auto bit = uint64_t{1} << (id & BitMask);
      if ((m_Words[word] & bit) != 0)
        return false;
      m_Words[word] |= bit;
      return true;
    }

    void
    Clear() noexcept
    {
      m_Words.fill(0);
      m_Highest = 0;
      m_Initialized = false;
    }

   private:
    std::array<uint64_t, NumWords> m_Words{};
    uint64_t m_Highest = 0;
    bool m_Initialized = false;
  };
}  // namespace llarp::iwp
