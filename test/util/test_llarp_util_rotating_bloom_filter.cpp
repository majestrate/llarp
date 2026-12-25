#include <llarp/util/rotating_bloom_filter.hpp>

#include <catch2/catch.hpp>

#include <cstdint>

using llarp::util::RotatingBloomFilter;

namespace
{
  uint64_t
  SplitMix64(uint64_t x) noexcept
  {
    x += 0x9e3779b97f4a7c15ULL;
    x = (x ^ (x >> 30U)) * 0xbf58476d1ce4e5b9ULL;
    x = (x ^ (x >> 27U)) * 0x94d049bb133111ebULL;
    return x ^ (x >> 31U);
  }
}  // namespace

TEST_CASE("RotatingBloomFilter detects duplicates and decays across rotations", "[bloom-filter]")
{
  SECTION("basic insert, duplicate rejection, and Clear")
  {
    RotatingBloomFilter bf{10s, 64, 4, 1000};
    REQUIRE(bf.NumWords == 64);
    REQUIRE(bf.NumBits == 64 * 64);
    REQUIRE(bf.NumHashes == 4);
    REQUIRE(bf.MaxItems == 1000);
    REQUIRE(bf.RotateInterval == 10s);

    const auto h1 = SplitMix64(1);
    const auto h2 = SplitMix64(2);

    REQUIRE_FALSE(bf.Contains(h1, h2));
    REQUIRE(bf.Insert(h1, h2, 100s));
    REQUIRE(bf.Contains(h1, h2));
    REQUIRE(bf.CurrentCount() == 1);
    REQUIRE_FALSE(bf.Insert(h1, h2, 100s));
    REQUIRE(bf.CurrentCount() == 1);

    // Zero stride (h2 == 0) is still accepted and tracked cleanly
    REQUIRE(bf.Insert(12345ULL, 0ULL, 100s));
    REQUIRE(bf.Contains(12345ULL, 0ULL));
    REQUIRE_FALSE(bf.Insert(12345ULL, 0ULL, 100s));

    bf.Clear();
    REQUIRE_FALSE(bf.Contains(h1, h2));
    REQUIRE(bf.CurrentCount() == 0);
    REQUIRE(bf.Insert(h1, h2, 100s));
  }

  SECTION("non-power-of-two num_words rounds up to next power of two")
  {
    RotatingBloomFilter bf{10s, 50, 4, 1000};
    REQUIRE(bf.NumWords == 64);
    REQUIRE(bf.Insert(SplitMix64(7), SplitMix64(8), 100s));
    REQUIRE(bf.Contains(SplitMix64(7), SplitMix64(8)));
  }

  SECTION("single interval rotates current into previous, second interval expires")
  {
    RotatingBloomFilter bf{10s, 64, 4, 1000};
    const auto a1 = SplitMix64(10);
    const auto a2 = SplitMix64(11);
    const auto b1 = SplitMix64(20);
    const auto b2 = SplitMix64(21);

    REQUIRE(bf.Insert(a1, a2, 100s));
    REQUIRE(bf.Contains(a1, a2));

    // At +9s: still in current generation
    REQUIRE_FALSE(bf.Insert(a1, a2, 109s));

    // At +10s: rotates A into previous, fresh current accepts B, A still rejected as replay
    REQUIRE(bf.Insert(b1, b2, 110s));
    REQUIRE(bf.CurrentCount() == 1);
    REQUIRE(bf.Contains(a1, a2));
    REQUIRE(bf.Contains(b1, b2));
    REQUIRE_FALSE(bf.Insert(a1, a2, 115s));
    REQUIRE_FALSE(bf.Insert(b1, b2, 115s));

    // At +20s: second rotation drops A from previous, moves B into previous
    bf.MaybeRotate(120s);
    REQUIRE_FALSE(bf.Contains(a1, a2));
    REQUIRE(bf.Contains(b1, b2));
    REQUIRE(bf.Insert(a1, a2, 120s));
    REQUIRE_FALSE(bf.Insert(b1, b2, 120s));
  }

  SECTION("2x interval idle jump clears both generations")
  {
    RotatingBloomFilter bf{10s, 64, 4, 1000};
    const auto h1 = SplitMix64(42);
    const auto h2 = SplitMix64(43);

    REQUIRE(bf.Insert(h1, h2, 100s));
    REQUIRE(bf.Contains(h1, h2));

    bf.MaybeRotate(120s);
    REQUIRE_FALSE(bf.Contains(h1, h2));
    REQUIRE(bf.CurrentCount() == 0);
    REQUIRE(bf.Insert(h1, h2, 120s));
  }

  SECTION("count-capped early rotation bounds load and preserves previous generation")
  {
    RotatingBloomFilter bf{10s, 64, 4, 5};
    const auto t = 100s;

    for (uint64_t i = 0; i < 5; ++i)
      REQUIRE(bf.Insert(SplitMix64(i * 2 + 1), SplitMix64(i * 2 + 2), t));
    REQUIRE(bf.CurrentCount() == 5);

    // Immediate replay of an item right at the cap must still be rejected without rotating
    REQUIRE_FALSE(bf.Insert(SplitMix64(1), SplitMix64(2), t));
    REQUIRE(bf.CurrentCount() == 5);

    // Inserting a 6th distinct item rotates the first 5 into previous
    REQUIRE(bf.Insert(SplitMix64(101), SplitMix64(102), t));
    REQUIRE(bf.CurrentCount() == 1);

    // All 5 items from the rotated generation remain rejected via previous
    for (uint64_t i = 0; i < 5; ++i)
      REQUIRE_FALSE(bf.Insert(SplitMix64(i * 2 + 1), SplitMix64(i * 2 + 2), t));
  }

  SECTION("false positive rate stays well within expected bounds at default sizing")
  {
    RotatingBloomFilter bf{};
    constexpr uint64_t count = 10'000;
    size_t false_positives = 0;
    for (uint64_t i = 0; i < count; ++i)
    {
      const auto h1 = SplitMix64(i * 2 + 1000);
      const auto h2 = SplitMix64(i * 2 + 1001);
      if (not bf.Insert(h1, h2, 100s))
        ++false_positives;
    }
    // Expected FP rate at 10k items in 1,048,576 bits with k=6 is ~2.6e-8 (< 1 expected)
    REQUIRE(false_positives <= 2);
  }
}
