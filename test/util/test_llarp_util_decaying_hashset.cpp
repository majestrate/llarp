#include <llarp/util/decaying_hashset.hpp>
#include <llarp/router_id.hpp>
#include <catch2/catch.hpp>

TEST_CASE("DecayingHashSet test decay static time", "[decaying-hashset]")
{
  static constexpr auto timeout = 5s;
  static constexpr auto now = 1s;
  llarp::util::DecayingHashSet<llarp::RouterID> hashset{timeout};
  const llarp::RouterID zero{};
  REQUIRE(zero.IsZero());
  REQUIRE(not hashset.Contains(zero));
  REQUIRE(hashset.Insert(zero, now));
  REQUIRE(hashset.Contains(zero));
  hashset.Decay(now + 1s);
  REQUIRE(hashset.Contains(zero));
  hashset.Decay(now + timeout);
  REQUIRE(not hashset.Contains(zero));
  hashset.Decay(now + timeout + 1s);
  REQUIRE(not hashset.Contains(zero));
}

TEST_CASE("DecayingHashSet releases buckets after decaying empty", "[decaying-hashset]")
{
  static constexpr auto timeout = 1s;
  llarp::util::DecayingHashSet<uint64_t> hashset{timeout};
  for (uint64_t i = 0; i < 4096; ++i)
    REQUIRE(hashset.Insert(i, 1s));
  REQUIRE(hashset.Size() == 4096);
  hashset.Decay(1s + timeout);
  REQUIRE(hashset.Empty());
  REQUIRE(hashset.Insert(1, 3s));
  REQUIRE(hashset.Size() == 1);
  REQUIRE(hashset.Contains(1));
}

TEST_CASE("DecayingHashSet test decay dynamic time", "[decaying-hashset]")
{
  static constexpr llarp_time_t timeout = 5s;
  const auto now = llarp::time_now_ms();
  llarp::util::DecayingHashSet<llarp::RouterID> hashset{timeout};
  const llarp::RouterID zero{};
  REQUIRE(zero.IsZero());
  REQUIRE(not hashset.Contains(zero));
  REQUIRE(hashset.Insert(zero, now));
  REQUIRE(hashset.Contains(zero));
  hashset.Decay(now + 1s);
  REQUIRE(hashset.Contains(zero));
  hashset.Decay(now + timeout);
  REQUIRE(not hashset.Contains(zero));
  hashset.Decay(now + timeout + 1s);
  REQUIRE(not hashset.Contains(zero));
}
