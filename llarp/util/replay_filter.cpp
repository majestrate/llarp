#include <llarp/util/replay_filter.hpp>

#include <algorithm>
#include <bit>

namespace llarp::util
{
  size_t
  ReplayFilter::NormalizeNumWords(size_t num_words) noexcept
  {
    return num_words <= 2 ? size_t{2} : std::bit_ceil(num_words);
  }

  ReplayFilter::ReplayFilter(size_t num_words)
      : NumWords{NormalizeNumWords(num_words)}
      , WindowSize{static_cast<uint64_t>(NumWords - 1) * WordBits}
      , m_WordMask{static_cast<uint64_t>(NumWords - 1)}
      , m_Words(NumWords, 0)
  {}

  bool
  ReplayFilter::Contains(uint64_t id) const noexcept
  {
    if (not m_Initialized)
      return false;
    if (id > m_Highest)
      return false;
    if (m_Highest - id >= WindowSize)
      return true;
    const auto word = static_cast<size_t>((id >> WordShift) & m_WordMask);
    const auto bit = uint64_t{1} << (id & BitMask);
    return (m_Words[word] & bit) != 0;
  }

  bool
  ReplayFilter::Insert(uint64_t id) noexcept
  {
    if (not m_Initialized)
    {
      m_Initialized = true;
      m_Highest = id;
      m_Words[static_cast<size_t>((id >> WordShift) & m_WordMask)] = uint64_t{1} << (id & BitMask);
      return true;
    }

    if (id > m_Highest)
    {
      const uint64_t old_word = m_Highest >> WordShift;
      const uint64_t new_word = id >> WordShift;
      const uint64_t word_diff = new_word - old_word;
      if (word_diff >= NumWords)
      {
        std::ranges::fill(m_Words, uint64_t{0});
      }
      else
      {
        for (uint64_t i = 1; i <= word_diff; ++i)
          m_Words[static_cast<size_t>((old_word + i) & m_WordMask)] = 0;
      }
      m_Highest = id;
      m_Words[static_cast<size_t>(new_word & m_WordMask)] |= uint64_t{1} << (id & BitMask);
      return true;
    }

    if (m_Highest - id >= WindowSize)
      return false;

    const auto word = static_cast<size_t>((id >> WordShift) & m_WordMask);
    const auto bit = uint64_t{1} << (id & BitMask);
    if ((m_Words[word] & bit) != 0)
      return false;
    m_Words[word] |= bit;
    return true;
  }

  void
  ReplayFilter::Clear() noexcept
  {
    std::ranges::fill(m_Words, uint64_t{0});
    m_Highest = 0;
    m_Initialized = false;
  }
}  // namespace llarp::util
