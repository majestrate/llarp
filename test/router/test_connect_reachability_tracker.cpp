#include <llarp/router/connect_reachability_tracker.hpp>
#include <llarp/runtime/actor.hpp>
#include <llarp/util/time.hpp>
#include <actor_test_util.hpp>
#include <catch2/catch.hpp>

using Tracker_t = llarp::ConnectReachabilityTracker;

static llarp::RouterID
MakeRouter(const char name)
{
  llarp::RouterID id{};
  id.Fill(name);
  return id;
}

TEST_CASE("Failed connects start an unreachable mark", "[connect-reachability]")
{
  llarp::runtime::Actor actor;
  Tracker_t tracker{actor};
  const auto router = MakeRouter('a');

  REQUIRE(not llarp::test::run_on(actor, tracker.IsUnreachable(router)));
  llarp::test::run_on(actor, tracker.RecordFailure(router, 1s));
  REQUIRE(llarp::test::run_on(actor, tracker.IsUnreachable(router)));
  REQUIRE(llarp::test::run_on(actor, tracker.TakeExpired(1s + Tracker_t::PurgeAge - 1ms)).empty());
  REQUIRE(llarp::test::run_on(actor, tracker.IsUnreachable(router)));
}

TEST_CASE("Unreachable routers expire after one hour", "[connect-reachability]")
{
  llarp::runtime::Actor actor;
  Tracker_t tracker{actor};
  const auto router = MakeRouter('b');
  const auto start = 5s;

  llarp::test::run_on(actor, tracker.RecordFailure(router, start));
  llarp::test::run_on(actor, tracker.RecordFailure(router, start + 10min));

  const auto expired = llarp::test::run_on(actor, tracker.TakeExpired(start + Tracker_t::PurgeAge));
  REQUIRE(expired == std::vector<llarp::RouterID>{router});
  REQUIRE(not llarp::test::run_on(actor, tracker.IsUnreachable(router)));
}

TEST_CASE("A successful connect clears the unreachable mark", "[connect-reachability]")
{
  llarp::runtime::Actor actor;
  Tracker_t tracker{actor};
  const auto router = MakeRouter('c');

  llarp::test::run_on(actor, tracker.RecordFailure(router, 1s));
  llarp::test::run_on(actor, tracker.RecordSuccess(router));
  REQUIRE(not llarp::test::run_on(actor, tracker.IsUnreachable(router)));
  REQUIRE(llarp::test::run_on(actor, tracker.TakeExpired(1s + Tracker_t::PurgeAge)).empty());
}

TEST_CASE("Unreachable tracking is per router", "[connect-reachability]")
{
  llarp::runtime::Actor actor;
  Tracker_t tracker{actor};
  const auto dead = MakeRouter('d');
  const auto live = MakeRouter('e');
  const auto start = 2s;

  llarp::test::run_on(actor, tracker.RecordFailure(dead, start));
  llarp::test::run_on(actor, tracker.RecordFailure(live, start));
  llarp::test::run_on(actor, tracker.RecordSuccess(live));

  const auto expired = llarp::test::run_on(actor, tracker.TakeExpired(start + Tracker_t::PurgeAge));
  REQUIRE(expired == std::vector<llarp::RouterID>{dead});
  REQUIRE(not llarp::test::run_on(actor, tracker.IsUnreachable(live)));
}
