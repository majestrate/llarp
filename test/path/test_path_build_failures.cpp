#include <llarp/path/path_build_failures.hpp>
#include <llarp/runtime/actor.hpp>
#include <llarp/util/time.hpp>
#include <catch2/catch.hpp>

using Tracker_t = llarp::path::PathBuildFailureTracker;

namespace
{
  template <typename T>
  T
  run_inline(llarp::runtime::Task<T> task)
  {
    auto h = task.release();
    h.resume();
    if constexpr (std::is_void_v<T>)
    {
      h.destroy();
    }
    else
    {
      T result = std::move(h.promise().value.value());
      h.destroy();
      return result;
    }
  }
}  // namespace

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
    REQUIRE(not run_inline(tracker.RecordFailure(relay, now + std::chrono::milliseconds{i})));

  REQUIRE(not run_inline(tracker.IsInvalid(relay, now + 1s)));
}

TEST_CASE("Twenty path build failures in ten minutes mark a relay invalid", "[path-build-failures]")
{
  llarp::runtime::Actor actor;
  Tracker_t tracker{actor};
  const auto relay = MakeRelay('b');
  const auto now = 1s;

  for (size_t i = 0; i < Tracker_t::FailThreshold - 1; ++i)
    REQUIRE(not run_inline(tracker.RecordFailure(relay, now + std::chrono::milliseconds{i})));

  REQUIRE(run_inline(tracker.RecordFailure(relay, now + 1s)));
  REQUIRE(run_inline(tracker.IsInvalid(relay, now + 1s)));
  REQUIRE(not run_inline(tracker.RecordFailure(relay, now + 2s)));
}

TEST_CASE("Path build failures outside the ten minute window do not count", "[path-build-failures]")
{
  llarp::runtime::Actor actor;
  Tracker_t tracker{actor};
  const auto relay = MakeRelay('c');
  const auto start = 1s;

  for (size_t i = 0; i < Tracker_t::FailThreshold - 1; ++i)
    REQUIRE(not run_inline(tracker.RecordFailure(relay, start)));

  const auto later = start + Tracker_t::Window;
  REQUIRE(not run_inline(tracker.RecordFailure(relay, later)));
  REQUIRE(not run_inline(tracker.IsInvalid(relay, later)));
}

TEST_CASE("Invalid relays recover after the ten minute window", "[path-build-failures]")
{
  llarp::runtime::Actor actor;
  Tracker_t tracker{actor};
  const auto relay = MakeRelay('d');
  const auto now = 1s;

  for (size_t i = 0; i < Tracker_t::FailThreshold; ++i)
    run_inline(tracker.RecordFailure(relay, now));

  REQUIRE(run_inline(tracker.IsInvalid(relay, now)));
  REQUIRE(run_inline(tracker.IsInvalid(relay, now + Tracker_t::Window - 1ms)));
  REQUIRE(not run_inline(tracker.IsInvalid(relay, now + Tracker_t::Window)));
}

TEST_CASE("Path build failure tracking is per relay", "[path-build-failures]")
{
  llarp::runtime::Actor actor;
  Tracker_t tracker{actor};
  const auto first = MakeRelay('e');
  const auto second = MakeRelay('f');
  const auto now = 1s;

  for (size_t i = 0; i < Tracker_t::FailThreshold; ++i)
    run_inline(tracker.RecordFailure(first, now));

  REQUIRE(run_inline(tracker.IsInvalid(first, now)));
  REQUIRE(not run_inline(tracker.IsInvalid(second, now)));
}
