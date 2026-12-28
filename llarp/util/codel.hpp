#pragma once

#include <chrono>
#include <cstdint>
#include <functional>

namespace llarp::util
{
  struct CoDelParams
  {
    using Duration = std::chrono::milliseconds;

    /// Standing-queue sojourn threshold before CoDel considers a queue persistently congested.
    Duration target{10};
    /// Observation window over which sojourn must remain above `target` before dropping.
    Duration interval{100};
    /// Minimum inter-drop interval under heavy congestion so dropNext always advances.
    Duration minDropInterval{1};
  };

  /// Per-queue RFC 8289 Controlled Delay (CoDel) AQM state machine.
  ///
  /// Tracks packet sojourn time across dequeues and signals head-drops only when a queue holds
  /// a standing backlog exceeding `target` continuously for at least `interval`, spacing
  /// subsequent drops by `interval / sqrt(count)`.
  class CoDelState
  {
   public:
    using Clock = std::chrono::steady_clock;
    using TimePoint = Clock::time_point;
    using Duration = CoDelParams::Duration;

    explicit CoDelState(CoDelParams params = {}) noexcept;

    /// Evaluate whether the dequeued packet with sojourn time `sojourn` should be head-dropped.
    /// `queueEmpty` should be true if no further packets remain in this queue after popping the
    /// candidate packet (so the final packet in a queue is never dropped).
    bool
    ShouldDrop(TimePoint now, Duration sojourn, bool queueEmpty) noexcept;

    void
    Reset() noexcept;

    bool
    IsDropping() const noexcept;

    uint32_t
    DropCount() const noexcept;

   private:
    TimePoint
    ControlLaw(TimePoint base) const noexcept;

    bool
    OkToDrop(TimePoint now, Duration sojourn, bool queueEmpty) noexcept;

    const CoDelParams m_Params;
    TimePoint m_FirstAboveTime{};
    TimePoint m_DropNext{};
    uint32_t m_Count{0};
    uint32_t m_LastCount{0};
    bool m_HasFirstAbove{false};
    bool m_Dropping{false};
  };

  struct TunnelCEMixerParams
  {
    using Duration = std::chrono::milliseconds;

    /// Upper bound on time-based deferral so sparse flows emit promptly.
    Duration maxDeferDelay{15};
    /// Randomized per-window coalescing cooldown range after emitting a CE mark.
    Duration minCoalesceWindow{50};
    Duration maxCoalesceWindow{100};
    /// Expire a latched pending CE mark if the path stays idle this long.
    Duration pendingMaxAge{500};
    /// Maximum number of eligible outbound frames a latched CE mark may be deferred.
    uint32_t maxDeferPackets{3};
  };

  /// Per-path 1-bit ECN CE randomized deferral + per-window coalescing mixer.
  ///
  /// Scrubs per-packet CE timing watermarks and caps CE bursts to at most one mark per
  /// randomized cooldown window without adding latency or reordering packets.
  class TunnelCEMixer
  {
   public:
    using Clock = CoDelState::Clock;
    using TimePoint = Clock::time_point;
    using Duration = TunnelCEMixerParams::Duration;

    explicit TunnelCEMixer(TunnelCEMixerParams params = {}) noexcept;

    /// Process one outbound v1 relay frame.
    /// - `incomingCE`: true if the frame arrived with CE set or local CoDel triggered on it.
    /// - `eligibleToEmit`: true if this frame may carry a deferred CE mark (e.g., bulk priority 0).
    /// - `rng`: callable returning a uniform uint64_t.
    /// Returns true if this frame should be emitted with CE set (0x80), false for unmarked (0x00).
    bool
    Process(
        bool incomingCE,
        bool eligibleToEmit,
        TimePoint now,
        const std::function<uint64_t()>& rng) noexcept;

    bool
    HasPending() const noexcept;

    void
    Reset() noexcept;

   private:
    const TunnelCEMixerParams m_Params;
    TimePoint m_DeferDeadline{};
    TimePoint m_CooldownUntil{};
    TimePoint m_PendingExpiresAt{};
    uint32_t m_DeferRemaining{0};
    bool m_Pending{false};
    bool m_HasCooldown{false};
  };
}  // namespace llarp::util
