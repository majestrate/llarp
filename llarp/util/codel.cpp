#include <llarp/util/codel.hpp>

#include <algorithm>
#include <cmath>

namespace llarp::util
{
  CoDelState::CoDelState(CoDelParams params) noexcept : m_Params{params}
  {}

  void
  CoDelState::Reset() noexcept
  {
    m_FirstAboveTime = TimePoint{};
    m_DropNext = TimePoint{};
    m_Count = 0;
    m_LastCount = 0;
    m_HasFirstAbove = false;
    m_Dropping = false;
  }

  bool
  CoDelState::IsDropping() const noexcept
  {
    return m_Dropping;
  }

  uint32_t
  CoDelState::DropCount() const noexcept
  {
    return m_Count;
  }

  CoDelState::TimePoint
  CoDelState::ControlLaw(TimePoint base) const noexcept
  {
    const double scaled =
        static_cast<double>(m_Params.interval.count()) / std::sqrt(static_cast<double>(m_Count));
    const auto delta = std::max(
        m_Params.minDropInterval, Duration{static_cast<Duration::rep>(std::llround(scaled))});
    return base + delta;
  }

  bool
  CoDelState::OkToDrop(TimePoint now, Duration sojourn, bool queueEmpty) noexcept
  {
    if (sojourn < m_Params.target or queueEmpty)
    {
      m_HasFirstAbove = false;
      return false;
    }

    if (not m_HasFirstAbove)
    {
      m_FirstAboveTime = now + m_Params.interval;
      m_HasFirstAbove = true;
      return false;
    }

    return now >= m_FirstAboveTime;
  }

  bool
  CoDelState::ShouldDrop(TimePoint now, Duration sojourn, bool queueEmpty) noexcept
  {
    const bool ok = OkToDrop(now, sojourn, queueEmpty);

    if (m_Dropping)
    {
      if (not ok)
      {
        m_Dropping = false;
        return false;
      }

      if (now >= m_DropNext)
      {
        ++m_Count;
        m_DropNext = ControlLaw(m_DropNext);
        return true;
      }
      return false;
    }

    if (ok)
    {
      m_Dropping = true;
      const uint32_t delta = m_Count - m_LastCount;
      if (delta > 1 and (now - m_DropNext) < (m_Params.interval * 16))
        m_Count = delta;
      else
        m_Count = 1;
      m_LastCount = m_Count;
      m_DropNext = ControlLaw(now);
      return true;
    }

    return false;
  }

  TunnelCEMixer::TunnelCEMixer(TunnelCEMixerParams params) noexcept : m_Params{params}
  {}

  bool
  TunnelCEMixer::Process(
      bool incomingCE,
      bool eligibleToEmit,
      TimePoint now,
      const std::function<uint64_t()>& rng) noexcept
  {
    if (m_Pending and now >= m_PendingExpiresAt)
      m_Pending = false;

    if (incomingCE and not m_Pending and (not m_HasCooldown or now >= m_CooldownUntil))
    {
      m_Pending = true;
      m_DeferRemaining =
          static_cast<uint32_t>(rng() % (static_cast<uint64_t>(m_Params.maxDeferPackets) + 1U));
      const auto maxDelayMs = m_Params.maxDeferDelay.count() > 0
          ? static_cast<uint64_t>(m_Params.maxDeferDelay.count())
          : uint64_t{0};
      const auto delay = maxDelayMs > 0
          ? Duration{static_cast<Duration::rep>(1U + (rng() % maxDelayMs))}
          : Duration{0};
      m_DeferDeadline = now + delay;
      m_PendingExpiresAt = now + m_Params.pendingMaxAge;
    }

    if (m_Pending and eligibleToEmit)
    {
      if (m_DeferRemaining == 0 or now >= m_DeferDeadline)
      {
        m_Pending = false;
        const auto span = (m_Params.maxCoalesceWindow > m_Params.minCoalesceWindow)
            ? static_cast<uint64_t>(
                  (m_Params.maxCoalesceWindow - m_Params.minCoalesceWindow).count())
            : uint64_t{0};
        const auto window = m_Params.minCoalesceWindow
            + Duration{static_cast<Duration::rep>(span > 0 ? (rng() % (span + 1U)) : 0U)};
        m_CooldownUntil = now + window;
        m_HasCooldown = true;
        return true;
      }
      --m_DeferRemaining;
    }

    return false;
  }

  bool
  TunnelCEMixer::HasPending() const noexcept
  {
    return m_Pending;
  }

  void
  TunnelCEMixer::Reset() noexcept
  {
    m_Pending = false;
    m_HasCooldown = false;
    m_DeferRemaining = 0;
    m_DeferDeadline = TimePoint{};
    m_CooldownUntil = TimePoint{};
    m_PendingExpiresAt = TimePoint{};
  }
}  // namespace llarp::util
