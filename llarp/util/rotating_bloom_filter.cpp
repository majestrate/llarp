#include <llarp/util/rotating_bloom_filter.hpp>

#include <algorithm>
#include <bit>
#include <utility>

namespace llarp::util
{
  size_t
  RotatingBloomFilter::NormalizeNumWords(size_t num_words) noexcept
  {
    return num_words == 0 ? size_t{1} : std::bit_ceil(num_words);
  }

  RotatingBloomFilter::RotatingBloomFilter(
      llarp_time_t rotate_interval, size_t num_words, size_t num_hashes, size_t max_items)
      : NumWords{NormalizeNumWords(num_words)}
      , NumBits{NumWords * WordBits}
      , NumHashes{num_hashes >= 1 ? num_hashes : size_t{1}}
      , MaxItems{max_items >= 1 ? max_items : size_t{1}}
      , RotateInterval{rotate_interval}
      , m_BitMask{static_cast<uint64_t>(NumBits) - 1}
      , m_Current(NumWords, 0)
      , m_Previous(NumWords, 0)
  {}

  bool
  RotatingBloomFilter::TestWords(
      const std::vector<uint64_t>& words, uint64_t h1, uint64_t h2) const noexcept
  {
    const uint64_t stride = h2 | uint64_t{1};
    for (size_t i = 0; i < NumHashes; ++i)
    {
      const uint64_t idx = (h1 + (static_cast<uint64_t>(i) * stride)) & m_BitMask;
      const auto word = static_cast<size_t>(idx >> WordShift);
      const uint64_t bit = uint64_t{1} << (idx & BitInWordMask);
      if ((words[word] & bit) == 0)
        return false;
    }
    return true;
  }

  bool
  RotatingBloomFilter::InsertIntoWords(
      std::vector<uint64_t>& words, uint64_t h1, uint64_t h2) const noexcept
  {
    const uint64_t stride = h2 | uint64_t{1};
    bool all_set = true;
    for (size_t i = 0; i < NumHashes; ++i)
    {
      const uint64_t idx = (h1 + (static_cast<uint64_t>(i) * stride)) & m_BitMask;
      const auto word = static_cast<size_t>(idx >> WordShift);
      const uint64_t bit = uint64_t{1} << (idx & BitInWordMask);
      if ((words[word] & bit) == 0)
      {
        words[word] |= bit;
        all_set = false;
      }
    }
    return not all_set;
  }

  void
  RotatingBloomFilter::MaybeRotate(llarp_time_t now) noexcept
  {
    if (not m_Initialized)
    {
      m_Initialized = true;
      m_LastRotate = now;
      return;
    }
    if (RotateInterval <= 0ms or now <= m_LastRotate)
      return;
    const auto elapsed = now - m_LastRotate;
    if (elapsed >= RotateInterval * 2)
    {
      std::ranges::fill(m_Current, uint64_t{0});
      std::ranges::fill(m_Previous, uint64_t{0});
      m_CurrentCount = 0;
      m_LastRotate = now;
    }
    else if (elapsed >= RotateInterval)
    {
      Rotate(now);
    }
  }

  bool
  RotatingBloomFilter::Contains(uint64_t h1, uint64_t h2) const noexcept
  {
    return TestWords(m_Current, h1, h2) or TestWords(m_Previous, h1, h2);
  }

  bool
  RotatingBloomFilter::Insert(uint64_t h1, uint64_t h2, llarp_time_t now) noexcept
  {
    MaybeRotate(now);
    if (TestWords(m_Previous, h1, h2))
      return false;
    if (m_CurrentCount >= MaxItems)
    {
      if (TestWords(m_Current, h1, h2))
        return false;
      Rotate(now);
    }
    if (not InsertIntoWords(m_Current, h1, h2))
      return false;
    ++m_CurrentCount;
    return true;
  }

  void
  RotatingBloomFilter::Rotate(llarp_time_t now) noexcept
  {
    std::swap(m_Current, m_Previous);
    std::ranges::fill(m_Current, uint64_t{0});
    m_CurrentCount = 0;
    m_LastRotate = now;
    m_Initialized = true;
  }

  void
  RotatingBloomFilter::Clear() noexcept
  {
    std::ranges::fill(m_Current, uint64_t{0});
    std::ranges::fill(m_Previous, uint64_t{0});
    m_CurrentCount = 0;
    m_LastRotate = 0s;
    m_Initialized = false;
  }

  size_t
  RotatingBloomFilter::CurrentCount() const noexcept
  {
    return m_CurrentCount;
  }
}  // namespace llarp::util
