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

TEST_CASE("TunnelCEMixer defers CE randomly by packet count or deadline and coalesces per window")
{
  using llarp::util::TunnelCEMixer;
  using llarp::util::TunnelCEMixerParams;

  const TunnelCEMixerParams params{
      .maxDeferDelay = 15ms,
      .minCoalesceWindow = 50ms,
      .maxCoalesceWindow = 100ms,
      .pendingMaxAge = 500ms,
      .maxDeferPackets = 3,
  };

  SECTION("Uncongested traffic never emits CE")
  {
    TunnelCEMixer mixer{params};
    auto now = TunnelCEMixer::Clock::now();
    auto zeroRng = []() { return uint64_t{0}; };
    for (int i = 0; i < 32; ++i)
    {
      CHECK_FALSE(mixer.Process(false, true, now, zeroRng));
      now += 5ms;
    }
    CHECK_FALSE(mixer.HasPending());
  }

  SECTION("Packet-count deferral shifts CE onto a subsequent frame and coalesces bursts")
  {
    TunnelCEMixer mixer{params};
    const auto t0 = TunnelCEMixer::Clock::now();
    // Sequence of rolls:
    // 1) deferPackets = 2 % 4 = 2
    // 2) deferDelay   = 1 + (14 % 15) = 15ms
    // 3) cooldown     = 50 + (20 % 51) = 70ms
    const std::array<uint64_t, 3> rolls{2, 14, 20};
    size_t idx = 0;
    auto seqRng = [&]() { return rolls[idx++ % rolls.size()]; };

    // Packet 0 arrives with CE=1 -> latched with deferRemaining=2, emits false (decremented to 1).
    CHECK_FALSE(mixer.Process(true, true, t0, seqRng));
    CHECK(mixer.HasPending());
    // Packet 1 also arrives with CE=1 (burst) -> coalesced, emits false (decremented to 0).
    CHECK_FALSE(mixer.Process(true, true, t0 + 1ms, seqRng));
    CHECK(mixer.HasPending());
    // Packet 2 (even with incomingCE=false) -> deferRemaining==0, emits true and arms 70ms cooldown.
    CHECK(mixer.Process(false, true, t0 + 2ms, seqRng));
    CHECK_FALSE(mixer.HasPending());

    // 50 consecutive CE=1 frames during the 70ms cooldown (t0+2ms .. t0+71ms) are all coalesced.
    for (int i = 0; i < 50; ++i)
    {
      CHECK_FALSE(mixer.Process(true, true, t0 + 2ms + std::chrono::milliseconds{i}, seqRng));
      CHECK_FALSE(mixer.HasPending());
    }

    // Once cooldown expires at t0 + 72ms, a new CE=1 can latch again.
    auto zeroRng = []() { return uint64_t{0}; };
    CHECK(mixer.Process(true, true, t0 + 72ms, zeroRng));
  }

  SECTION("Time-based deadline emits deferred CE promptly for sparse flows")
  {
    TunnelCEMixer mixer{params};
    const auto t0 = TunnelCEMixer::Clock::now();
    // deferPackets = 3, deferDelay = 1 + (9 % 15) = 10ms, cooldown = 50ms.
    const std::array<uint64_t, 3> rolls{3, 9, 0};
    size_t idx = 0;
    auto seqRng = [&]() { return rolls[idx++ % rolls.size()]; };

    CHECK_FALSE(mixer.Process(true, true, t0, seqRng));
    CHECK(mixer.HasPending());
    // Next packet arrives 10ms later -> deadline met even though deferRemaining == 2.
    CHECK(mixer.Process(false, true, t0 + 10ms, seqRng));
    CHECK_FALSE(mixer.HasPending());
  }

  SECTION("Pending CE expires after idle gap exceeding pendingMaxAge")
  {
    TunnelCEMixer mixer{params};
    const auto t0 = TunnelCEMixer::Clock::now();
    auto threeRng = []() { return uint64_t{3}; };

    CHECK_FALSE(mixer.Process(true, true, t0, threeRng));
    CHECK(mixer.HasPending());
    CHECK_FALSE(mixer.Process(false, true, t0 + 500ms, threeRng));
    CHECK_FALSE(mixer.HasPending());
  }

  SECTION("Ineligible frames strip incoming CE without emitting onto protected frames")
  {
    TunnelCEMixer mixer{params};
    const auto t0 = TunnelCEMixer::Clock::now();
    auto zeroRng = []() { return uint64_t{0}; };

    // Small/high-priority frame with CE=1 is stripped (returns false) and latches for next bulk.
    CHECK_FALSE(mixer.Process(true, false, t0, zeroRng));
    CHECK(mixer.HasPending());
    // Subsequent bulk frame receives the deferred CE.
    CHECK(mixer.Process(false, true, t0 + 1ms, zeroRng));
    CHECK_FALSE(mixer.HasPending());
  }

  SECTION("Consecutive ineligible frames do not consume packet-count deferral budget")
  {
    TunnelCEMixer mixer{params};
    const auto t0 = TunnelCEMixer::Clock::now();
    // deferPackets = 2, deferDelay = 15ms, cooldown = 50ms
    const std::array<uint64_t, 3> rolls{2, 14, 0};
    size_t idx = 0;
    auto seqRng = [&]() { return rolls[idx++ % rolls.size()]; };

    CHECK_FALSE(mixer.Process(true, true, t0, seqRng));  // remaining: 2 -> 1
    CHECK(mixer.HasPending());
    // Five ineligible frames must not decrement remaining or emit CE.
    for (int i = 0; i < 5; ++i)
    {
      CHECK_FALSE(mixer.Process(false, false, t0 + 1ms, seqRng));
      CHECK(mixer.HasPending());
    }
    // Next eligible frame decrements 1 -> 0; the one after emits.
    CHECK_FALSE(mixer.Process(false, true, t0 + 2ms, seqRng));
    CHECK(mixer.HasPending());
    CHECK(mixer.Process(false, true, t0 + 3ms, seqRng));
    CHECK_FALSE(mixer.HasPending());
  }

  SECTION("Zero defer limits emit immediately and inverted coalesce range clamps safely")
  {
    TunnelCEMixer mixer{TunnelCEMixerParams{
        .maxDeferDelay = 0ms,
        .minCoalesceWindow = 80ms,
        .maxCoalesceWindow = 40ms,  // intentionally inverted
        .pendingMaxAge = 500ms,
        .maxDeferPackets = 0,
    }};
    const auto t0 = TunnelCEMixer::Clock::now();
    auto maxRng = []() { return uint64_t{999}; };

    CHECK(mixer.Process(true, true, t0, maxRng));
    CHECK_FALSE(mixer.HasPending());
    // Cooldown must clamp span to 0 and use minCoalesceWindow (80ms).
    CHECK_FALSE(mixer.Process(true, true, t0 + 79ms, maxRng));
    CHECK(mixer.Process(true, true, t0 + 80ms, maxRng));
  }

  SECTION("Expired pending CE re-latches fresh if incomingCE is true on the same call")
  {
    TunnelCEMixer mixer{params};
    const auto t0 = TunnelCEMixer::Clock::now();
    auto zeroRng = []() { return uint64_t{0}; };

    // Latch with ineligible frame so it stays pending until expiry.
    CHECK_FALSE(mixer.Process(true, false, t0, zeroRng));
    CHECK(mixer.HasPending());
    // At t0 + pendingMaxAge, old pending expires, then incomingCE=true re-latches and emits.
    CHECK(mixer.Process(true, true, t0 + 500ms, zeroRng));
    CHECK_FALSE(mixer.HasPending());

    // Reset() clears cooldown so CE can immediately emit again.
    CHECK_FALSE(mixer.Process(true, true, t0 + 501ms, zeroRng));
    mixer.Reset();
    CHECK_FALSE(mixer.HasPending());
    CHECK(mixer.Process(true, true, t0 + 501ms, zeroRng));
  }
}

TEST_CASE("CoDelState edge boundaries: target equality, empty queue exit, minDropInterval, and Reset")
{
  SECTION("Exact sojourn == target and exact now == firstAboveTime enter dropping")
  {
    CoDelState codel{CoDelParams{.target = 10ms, .interval = 100ms}};
    const auto t0 = CoDelState::Clock::now();
    CHECK_FALSE(codel.ShouldDrop(t0, 10ms, false));
    CHECK_FALSE(codel.ShouldDrop(t0 + 99ms, 10ms, false));
    CHECK(codel.ShouldDrop(t0 + 100ms, 10ms, false));
    CHECK(codel.IsDropping());

    // Emptying the queue while already in dropping state exits dropping immediately.
    CHECK_FALSE(codel.ShouldDrop(t0 + 200ms, 50ms, true));
    CHECK_FALSE(codel.IsDropping());

    // Reset clears count and timers completely.
    codel.Reset();
    CHECK_FALSE(codel.IsDropping());
    CHECK(codel.DropCount() == 0);
  }

  SECTION("minDropInterval floors drop spacing at very high drop counts")
  {
    CoDelState codel{CoDelParams{.target = 1ms, .interval = 2ms, .minDropInterval = 5ms}};
    auto now = CoDelState::Clock::now();
    CHECK_FALSE(codel.ShouldDrop(now, 10ms, false));
    now += 2ms;
    CHECK(codel.ShouldDrop(now, 10ms, false));
    // ControlLaw(now) must be at least now + 5ms (minDropInterval), not now + 2ms.
    CHECK_FALSE(codel.ShouldDrop(now + 4ms, 10ms, false));
    CHECK(codel.ShouldDrop(now + 5ms, 10ms, false));
  }

  SECTION("Re-entry with delta == 1 resets count to 1")
  {
    CoDelState codel{CoDelParams{.target = 10ms, .interval = 100ms}};
    auto now = CoDelState::Clock::now();

    // First entry sets count=1, lastCount=1 -> delta=0 -> re-entry resets count=1.
    CHECK_FALSE(codel.ShouldDrop(now, 20ms, false));
    now += 100ms;
    REQUIRE(codel.ShouldDrop(now, 20ms, false));
    REQUIRE(codel.DropCount() == 1);
    now += 100ms;
    REQUIRE(codel.ShouldDrop(now, 20ms, false));
    REQUIRE(codel.DropCount() == 2);  // delta == 1

    // Exit dropping and re-enter quickly: delta == 1 is NOT > 1 so count resets to 1.
    now += 10ms;
    CHECK_FALSE(codel.ShouldDrop(now, 1ms, false));
    now += 10ms;
    CHECK_FALSE(codel.ShouldDrop(now, 20ms, false));
    now += 100ms;
    CHECK(codel.ShouldDrop(now, 20ms, false));
    CHECK(codel.DropCount() == 1);
  }

  SECTION("Re-entry at exact 16 * interval boundary resets count to 1 (strict <)")
  {
    CoDelState codel{CoDelParams{.target = 10ms, .interval = 100ms}};
    auto now = CoDelState::Clock::now();

    // Drive count to 5 (lastCount = 1, delta = 4 > 1).
    REQUIRE_FALSE(codel.ShouldDrop(now, 20ms, false));
    now += 100ms;
    REQUIRE(codel.ShouldDrop(now, 20ms, false));  // count=1, dropNext = now + 100ms
    for (uint32_t expected = 2; expected <= 5; ++expected)
    {
      now += 100ms;
      REQUIRE(codel.ShouldDrop(now, 20ms, false));
      REQUIRE(codel.DropCount() == expected);
    }
    // After count=5 drop, dropNext = now_5 + round(100 / sqrt(5)) = now_5 + 45ms.
    const auto dropNextAfter5 = now + 45ms;

    // Exit dropping, then re-enter such that re-entry `now == dropNextAfter5 + 16 * interval`.
    REQUIRE_FALSE(codel.ShouldDrop(now + 1ms, 1ms, false));
    const auto armTime = dropNextAfter5 + 1500ms;  // +100ms interval -> exact 1600ms
    REQUIRE_FALSE(codel.ShouldDrop(armTime, 20ms, false));
    REQUIRE(codel.ShouldDrop(armTime + 100ms, 20ms, false));
    // Strict `< 16 * interval` fails at exact equality, so count resets to 1.
    CHECK(codel.DropCount() == 1);
  }
}
