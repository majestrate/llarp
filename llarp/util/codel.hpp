#pragma once

#include <chrono>
#include <cstdint>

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
}  // namespace llarp::util
