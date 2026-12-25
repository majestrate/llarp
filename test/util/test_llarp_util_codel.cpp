#include <llarp/util/codel.hpp>

#include <catch2/catch.hpp>

#include <chrono>

using namespace std::chrono_literals;
using llarp::util::CoDelParams;
using llarp::util::CoDelState;

TEST_CASE("CoDelState never drops when sojourn stays below target or queue empties")
{
  CoDelState codel{CoDelParams{.target = 10ms, .interval = 100ms}};
  auto now = CoDelState::Clock::now();

  for (int i = 0; i < 50; ++i)
  {
    now += 10ms;
    REQUIRE_FALSE(codel.ShouldDrop(now, 9ms, false));
  }
  REQUIRE_FALSE(codel.IsDropping());

  // Even high sojourn on the final packet (queueEmpty == true) must never drop.
  for (int i = 0; i < 20; ++i)
  {
    now += 20ms;
    REQUIRE_FALSE(codel.ShouldDrop(now, 50ms, true));
  }
  REQUIRE_FALSE(codel.IsDropping());
}

TEST_CASE("CoDelState tolerates transient bursts shorter than interval")
{
  CoDelState codel{CoDelParams{.target = 10ms, .interval = 100ms}};
  auto now = CoDelState::Clock::now();

  // Sustained high sojourn for 90ms (< 100ms interval) must not drop.
  for (int i = 0; i < 10; ++i)
  {
    REQUIRE_FALSE(codel.ShouldDrop(now, 25ms, false));
    now += 10ms;
  }
  // Sojourn drops below target at 100ms before interval completes -> timer resets.
  REQUIRE_FALSE(codel.ShouldDrop(now, 5ms, false));
  REQUIRE_FALSE(codel.IsDropping());

  // Another 80ms burst still does not drop.
  for (int i = 0; i < 8; ++i)
  {
    now += 10ms;
    REQUIRE_FALSE(codel.ShouldDrop(now, 25ms, false));
  }
  REQUIRE_FALSE(codel.IsDropping());
}

TEST_CASE("CoDelState enters dropping state after interval and spaces drops by interval/sqrt(count)")
{
  CoDelState codel{CoDelParams{.target = 10ms, .interval = 100ms}};
  const auto t0 = CoDelState::Clock::now();

  // First packet above target arms firstAboveTime = t0 + 100ms.
  REQUIRE_FALSE(codel.ShouldDrop(t0, 20ms, false));
  REQUIRE_FALSE(codel.ShouldDrop(t0 + 99ms, 20ms, false));

  // At t0 + 100ms, enters dropping state with count=1 and drops once.
  REQUIRE(codel.ShouldDrop(t0 + 100ms, 20ms, false));
  REQUIRE(codel.IsDropping());
  REQUIRE(codel.DropCount() == 1);

  // Next drop scheduled at t0 + 100ms + 100ms / sqrt(1) = t0 + 200ms.
  REQUIRE_FALSE(codel.ShouldDrop(t0 + 199ms, 20ms, false));
  REQUIRE(codel.ShouldDrop(t0 + 200ms, 20ms, false));
  REQUIRE(codel.DropCount() == 2);

  // Next drop scheduled at t0 + 200ms + round(100 / sqrt(2)) = t0 + 271ms.
  REQUIRE_FALSE(codel.ShouldDrop(t0 + 270ms, 20ms, false));
  REQUIRE(codel.ShouldDrop(t0 + 271ms, 20ms, false));
  REQUIRE(codel.DropCount() == 3);

  // Dropping below target exits dropping state immediately.
  REQUIRE_FALSE(codel.ShouldDrop(t0 + 280ms, 4ms, false));
  REQUIRE_FALSE(codel.IsDropping());
}

TEST_CASE("CoDelState preserves control-law rate on quick re-entry and resets after long idle")
{
  CoDelState codel{CoDelParams{.target = 10ms, .interval = 100ms}};
  auto now = CoDelState::Clock::now();

  // Drive count up to 5.
  REQUIRE_FALSE(codel.ShouldDrop(now, 20ms, false));
  now += 100ms;
  REQUIRE(codel.ShouldDrop(now, 20ms, false));  // count=1
  for (int expected = 2; expected <= 5; ++expected)
  {
    now += 100ms;
    REQUIRE(codel.ShouldDrop(now, 20ms, false));
    REQUIRE(codel.DropCount() == static_cast<uint32_t>(expected));
  }

  // Exit dropping state briefly, then re-enter within 16 * interval.
  now += 10ms;
  REQUIRE_FALSE(codel.ShouldDrop(now, 2ms, false));
  REQUIRE_FALSE(codel.IsDropping());

  now += 10ms;
  REQUIRE_FALSE(codel.ShouldDrop(now, 20ms, false));
  now += 100ms;
  REQUIRE(codel.ShouldDrop(now, 20ms, false));
  REQUIRE(codel.IsDropping());
  // delta = 5 - 1 = 4 (> 1), so re-entry starts at count=4 instead of 1.
  REQUIRE(codel.DropCount() == 4);

  // Exit and wait longer than 16 * interval (1600ms) -> re-entry resets count to 1.
  now += 10ms;
  REQUIRE_FALSE(codel.ShouldDrop(now, 2ms, false));
  now += 2000ms;
  REQUIRE_FALSE(codel.ShouldDrop(now, 20ms, false));
  now += 100ms;
  REQUIRE(codel.ShouldDrop(now, 20ms, false));
  REQUIRE(codel.DropCount() == 1);
}
