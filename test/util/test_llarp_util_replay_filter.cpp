#include <llarp/util/replay_filter.hpp>

#include <catch2/catch.hpp>

#include <cstdint>
#include <limits>

using llarp::util::ReplayFilter;

TEST_CASE("ReplayFilter sliding window tracks monotonic and out-of-order IDs", "[replay-filter]")
{
  SECTION("empty filter and id 0")
  {
    ReplayFilter rf;
    REQUIRE(rf.NumWords == ReplayFilter::DefaultNumWords);
    REQUIRE(rf.WindowSize == (ReplayFilter::DefaultNumWords - 1) * 64);
    REQUIRE_FALSE(rf.Contains(0));
    REQUIRE_FALSE(rf.Contains(1));
    REQUIRE_FALSE(rf.Contains(std::numeric_limits<uint64_t>::max()));

    REQUIRE(rf.Insert(0));
    REQUIRE(rf.Contains(0));
    REQUIRE_FALSE(rf.Insert(0));
    REQUIRE_FALSE(rf.Contains(1));
  }

  SECTION("num_words normalization enforces power of two >= 2")
  {
    const ReplayFilter rf0{0};
    REQUIRE(rf0.NumWords == 2);
    REQUIRE(rf0.WindowSize == 64);

    const ReplayFilter rf1{1};
    REQUIRE(rf1.NumWords == 2);
    REQUIRE(rf1.WindowSize == 64);

    const ReplayFilter rf3{3};
    REQUIRE(rf3.NumWords == 4);
    REQUIRE(rf3.WindowSize == 192);
  }

  SECTION("out-of-order within window")
  {
    ReplayFilter rf{4};
    REQUIRE(rf.WindowSize == 192);

    REQUIRE(rf.Insert(100));
    REQUIRE(rf.Contains(100));
    REQUIRE_FALSE(rf.Insert(100));

    // Unseen IDs below m_Highest but inside the window must not be treated as replays
    REQUIRE_FALSE(rf.Contains(0));
    REQUIRE_FALSE(rf.Contains(50));
    REQUIRE_FALSE(rf.Contains(99));

    REQUIRE(rf.Insert(0));
    REQUIRE(rf.Contains(0));
    REQUIRE_FALSE(rf.Insert(0));

    REQUIRE(rf.Insert(63));
    REQUIRE(rf.Insert(64));
    REQUIRE(rf.Contains(63));
    REQUIRE(rf.Contains(64));
    REQUIRE_FALSE(rf.Contains(62));
    REQUIRE_FALSE(rf.Contains(65));
  }

  SECTION("exact word-wrap window boundary")
  {
    ReplayFilter rf{2};
    REQUIRE(rf.WindowSize == 64);

    // Advance across word boundary 0 -> 1 -> 2
    REQUIRE(rf.Insert(63));
    REQUIRE(rf.Insert(64));
    REQUIRE(rf.Contains(63));
    REQUIRE(rf.Contains(64));
    // id 0 is now exactly WindowSize (64) behind 64 -> behind window
    REQUIRE(rf.Contains(0));
    REQUIRE_FALSE(rf.Insert(0));
    // id 1 is 63 behind 64 -> still in window and unseen
    REQUIRE_FALSE(rf.Contains(1));
    REQUIRE(rf.Insert(1));
    REQUIRE(rf.Contains(1));

    // Advance into word 2 (wraps back to slot 0)
    REQUIRE(rf.Insert(128));
    REQUIRE(rf.Contains(128));
    // id 64 is now 64 behind 128 -> behind window
    REQUIRE(rf.Contains(64));
    REQUIRE_FALSE(rf.Insert(64));
    // id 65 is 63 behind 128 -> still in window and unseen
    REQUIRE_FALSE(rf.Contains(65));
    REQUIRE(rf.Insert(65));
    REQUIRE(rf.Contains(65));
    REQUIRE_FALSE(rf.Insert(65));
  }

  SECTION("large forward jump clears stale ring bits")
  {
    ReplayFilter rf{4};
    REQUIRE(rf.Insert(5));
    REQUIRE(rf.Insert(10));

    // Jump by more than NumWords * 64 (full ring clear)
    REQUIRE(rf.Insert(10'000));
    REQUIRE(rf.Contains(10'000));
    REQUIRE(rf.Contains(5));
    REQUIRE_FALSE(rf.Insert(5));
    // Unseen ID inside the new window whose slot previously held bit 5
    const uint64_t aliased = 10'000 - 100;
    REQUIRE_FALSE(rf.Contains(aliased));
    REQUIRE(rf.Insert(aliased));
    REQUIRE(rf.Contains(aliased));
  }

  SECTION("sustained sequential stream across multiple wraps")
  {
    ReplayFilter rf{4};
    for (uint64_t i = 0; i < 2000; ++i)
    {
      REQUIRE_FALSE(rf.Contains(i));
      REQUIRE(rf.Insert(i));
      REQUIRE(rf.Contains(i));
      REQUIRE_FALSE(rf.Insert(i));
    }
    REQUIRE(rf.Contains(0));
    REQUIRE(rf.Contains(1999));
    REQUIRE_FALSE(rf.Contains(2000));
  }

  SECTION("uint64_t max boundary and Clear")
  {
    ReplayFilter rf{4};
    const uint64_t max_id = std::numeric_limits<uint64_t>::max();
    REQUIRE(rf.Insert(max_id - 2));
    REQUIRE(rf.Insert(max_id));
    REQUIRE(rf.Contains(max_id));
    REQUIRE(rf.Contains(max_id - 2));
    REQUIRE_FALSE(rf.Contains(max_id - 1));
    REQUIRE(rf.Insert(max_id - 1));
    REQUIRE(rf.Contains(max_id - 1));

    rf.Clear();
    REQUIRE_FALSE(rf.Contains(0));
    REQUIRE_FALSE(rf.Contains(max_id));
    REQUIRE(rf.Insert(0));
  }
}
