#include <llarp/path/path_health_tracker.hpp>
#include <llarp/runtime/actor.hpp>
#include <llarp/util/time.hpp>
#include <actor_test_util.hpp>
#include <catch2/catch.hpp>

#include <optional>
#include <vector>

using Tracker_t = llarp::path::PathBuildFailureTracker;

static llarp::RouterID
MakeRelay(const char name)
{
  llarp::RouterID id{};
  id.Fill(name);
  return id;
}

static std::vector<llarp::RouterID>
MakeHops(std::initializer_list<char> names)
{
  std::vector<llarp::RouterID> hops;
  for (const auto name : names)
    hops.push_back(MakeRelay(name));
  return hops;
}

TEST_CASE("A single relay failing to build over a hop does not mark it invalid", "[path-build-failures]")
{
  llarp::runtime::Actor actor;
  Tracker_t tracker{actor};
  const auto hops = MakeHops({'a', 'b', 'c'});
  const auto now = 1s;

  for (size_t i = 0; i < 20; ++i)
  {
    const auto invalid = llarp::test::run_on(
        actor, tracker.RecordFailure(hops, hops[2], now + std::chrono::milliseconds{i}));
    REQUIRE(invalid.empty());
  }

  REQUIRE(not llarp::test::run_on(actor, tracker.IsInvalid(hops[1], now + 1s)));
  REQUIRE(not llarp::test::run_on(actor, tracker.IsInvalid(hops[2], now + 1s)));
}

TEST_CASE("An elevated number of relays failing to build over a hop marks it invalid", "[path-build-failures]")
{
  llarp::runtime::Actor actor;
  Tracker_t tracker{actor};
  const auto target = MakeRelay('t');
  const auto now = 1s;

  std::vector<llarp::RouterID> newlyInvalid;
  for (size_t i = 0; i < Tracker_t::DistinctRelayThreshold; ++i)
  {
    const auto hops = std::vector<llarp::RouterID>{MakeRelay(static_cast<char>('a' + i)), target};
    newlyInvalid = llarp::test::run_on(
        actor, tracker.RecordFailure(hops, target, now + std::chrono::milliseconds{i}));
  }

  REQUIRE(newlyInvalid.size() == 1);
  REQUIRE(newlyInvalid.front() == target);
  REQUIRE(llarp::test::run_on(actor, tracker.IsInvalid(target, now + 1s)));
}

TEST_CASE("Path build failures outside the ten minute window do not count", "[path-build-failures]")
{
  llarp::runtime::Actor actor;
  Tracker_t tracker{actor};
  const auto target = MakeRelay('t');
  const auto start = 1s;

  for (size_t i = 0; i < Tracker_t::DistinctRelayThreshold - 1; ++i)
  {
    const auto hops = std::vector<llarp::RouterID>{MakeRelay(static_cast<char>('a' + i)), target};
    REQUIRE(llarp::test::run_on(actor, tracker.RecordFailure(hops, target, start)).empty());
  }

  const auto later = start + Tracker_t::Window;
  const auto hops = std::vector<llarp::RouterID>{MakeRelay('z'), target};
  REQUIRE(llarp::test::run_on(actor, tracker.RecordFailure(hops, target, later)).empty());
  REQUIRE(not llarp::test::run_on(actor, tracker.IsInvalid(target, later)));
}

TEST_CASE("Invalid relays recover after the ten minute window", "[path-build-failures]")
{
  llarp::runtime::Actor actor;
  Tracker_t tracker{actor};
  const auto target = MakeRelay('t');
  const auto now = 1s;

  for (size_t i = 0; i < Tracker_t::DistinctRelayThreshold; ++i)
  {
    const auto hops = std::vector<llarp::RouterID>{MakeRelay(static_cast<char>('a' + i)), target};
    llarp::test::run_on(actor, tracker.RecordFailure(hops, target, now));
  }

  REQUIRE(llarp::test::run_on(actor, tracker.IsInvalid(target, now)));
  REQUIRE(llarp::test::run_on(actor, tracker.IsInvalid(target, now + Tracker_t::Window - 1ms)));
  REQUIRE(not llarp::test::run_on(actor, tracker.IsInvalid(target, now + Tracker_t::Window)));
}

TEST_CASE("Path build failure tracking is per relay", "[path-build-failures]")
{
  llarp::runtime::Actor actor;
  Tracker_t tracker{actor};
  const auto first = MakeRelay('e');
  const auto second = MakeRelay('f');
  const auto now = 1s;

  for (size_t i = 0; i < Tracker_t::DistinctRelayThreshold; ++i)
  {
    const auto hops = std::vector<llarp::RouterID>{MakeRelay(static_cast<char>('a' + i)), first};
    llarp::test::run_on(actor, tracker.RecordFailure(hops, first, now));
  }

  REQUIRE(llarp::test::run_on(actor, tracker.IsInvalid(first, now)));
  REQUIRE(not llarp::test::run_on(actor, tracker.IsInvalid(second, now)));
}

TEST_CASE("Unknown path build timeouts do not invalidate hops", "[path-build-failures]")
{
  llarp::runtime::Actor actor;
  Tracker_t tracker{actor};
  const auto now = 1s;

  for (size_t i = 0; i < Tracker_t::DistinctRelayThreshold + 2; ++i)
  {
    const auto hops = std::vector<llarp::RouterID>{
        MakeRelay(static_cast<char>('a' + i)), MakeRelay('b'), MakeRelay('c')};
    REQUIRE(llarp::test::run_on(
                actor, tracker.RecordFailure(hops, std::nullopt, now + std::chrono::milliseconds{i}))
                .empty());
  }

  REQUIRE(not llarp::test::run_on(actor, tracker.IsInvalid(MakeRelay('b'), now + 1s)));
  REQUIRE(not llarp::test::run_on(actor, tracker.IsInvalid(MakeRelay('c'), now + 1s)));
}

TEST_CASE("First hop congestion does not invalidate the second hop", "[path-build-failures]")
{
  llarp::runtime::Actor actor;
  Tracker_t tracker{actor};
  const auto second = MakeRelay('b');
  const auto now = 1s;

  for (size_t i = 0; i < Tracker_t::DistinctRelayThreshold; ++i)
  {
    const auto first = MakeRelay(static_cast<char>('a' + i));
    const auto hops = std::vector<llarp::RouterID>{first, second, MakeRelay('c')};
    REQUIRE(llarp::test::run_on(actor, tracker.RecordFailure(hops, first, now)).empty());
  }

  REQUIRE(not llarp::test::run_on(actor, tracker.IsInvalid(second, now + 1s)));
}
