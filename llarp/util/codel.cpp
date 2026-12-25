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
}  // namespace llarp::util
