#include <llarp/path/path_health_tracker.hpp>
#include <llarp/runtime/actor.hpp>
#include <llarp/util/time.hpp>
#include <actor_test_util.hpp>
#include <catch2/catch.hpp>

using Tracker_t = llarp::path::PathBuildFailureTracker;

static llarp::RouterID
MakeRelay(const char name)
{
  llarp::RouterID id{};
  id.Fill(name);
  return id;
}

TEST_CASE("Path build failures below threshold stay valid", "[path-build-failures]")
{
  llarp::runtime::Actor actor;
  Tracker_t tracker{actor};
  const auto relay = MakeRelay('a');
  const auto now = 1s;

  for (size_t i = 0; i < Tracker_t::FailThreshold - 1; ++i)
    REQUIRE(not llarp::test::run_on(
        actor, tracker.RecordFailure(relay, now + std::chrono::milliseconds{i})));

  REQUIRE(not llarp::test::run_on(actor, tracker.IsInvalid(relay, now + 1s)));
}

TEST_CASE("Twenty path build failures in ten minutes mark a relay invalid", "[path-build-failures]")
{
  llarp::runtime::Actor actor;
  Tracker_t tracker{actor};
  const auto relay = MakeRelay('b');
  const auto now = 1s;

  for (size_t i = 0; i < Tracker_t::FailThreshold - 1; ++i)
    REQUIRE(not llarp::test::run_on(
        actor, tracker.RecordFailure(relay, now + std::chrono::milliseconds{i})));

  REQUIRE(llarp::test::run_on(actor, tracker.RecordFailure(relay, now + 1s)));
  REQUIRE(llarp::test::run_on(actor, tracker.IsInvalid(relay, now + 1s)));
  REQUIRE(not llarp::test::run_on(actor, tracker.RecordFailure(relay, now + 2s)));
}

TEST_CASE("Path build failures outside the ten minute window do not count", "[path-build-failures]")
{
  llarp::runtime::Actor actor;
  Tracker_t tracker{actor};
  const auto relay = MakeRelay('c');
  const auto start = 1s;

  for (size_t i = 0; i < Tracker_t::FailThreshold - 1; ++i)
    REQUIRE(not llarp::test::run_on(actor, tracker.RecordFailure(relay, start)));

  const auto later = start + Tracker_t::Window;
  REQUIRE(not llarp::test::run_on(actor, tracker.RecordFailure(relay, later)));
  REQUIRE(not llarp::test::run_on(actor, tracker.IsInvalid(relay, later)));
}

TEST_CASE("Invalid relays recover after the ten minute window", "[path-build-failures]")
{
  llarp::runtime::Actor actor;
  Tracker_t tracker{actor};
  const auto relay = MakeRelay('d');
  const auto now = 1s;

  for (size_t i = 0; i < Tracker_t::FailThreshold; ++i)
    llarp::test::run_on(actor, tracker.RecordFailure(relay, now));

  REQUIRE(llarp::test::run_on(actor, tracker.IsInvalid(relay, now)));
  REQUIRE(llarp::test::run_on(actor, tracker.IsInvalid(relay, now + Tracker_t::Window - 1ms)));
  REQUIRE(not llarp::test::run_on(actor, tracker.IsInvalid(relay, now + Tracker_t::Window)));
}

TEST_CASE("Path build failure tracking is per relay", "[path-build-failures]")
{
  llarp::runtime::Actor actor;
  Tracker_t tracker{actor};
  const auto first = MakeRelay('e');
  const auto second = MakeRelay('f');
  const auto now = 1s;

  for (size_t i = 0; i < Tracker_t::FailThreshold; ++i)
    llarp::test::run_on(actor, tracker.RecordFailure(first, now));

  REQUIRE(llarp::test::run_on(actor, tracker.IsInvalid(first, now)));
  REQUIRE(not llarp::test::run_on(actor, tracker.IsInvalid(second, now)));
}
