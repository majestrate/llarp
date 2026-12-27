#pragma once

#include <algorithm>
#include <cstddef>
#include <limits>
#include <ranges>
#include <span>

namespace llarp::util
{
  struct FairnessSummary
  {
    double jainsIndex = 0.0;
    double maxMinRatio = 0.0;
    double min = 0.0;
    double max = 0.0;
    double sum = 0.0;
    size_t count = 0;
  };

  /// Compute Jain's Fairness Index: (sum(x_i))^2 / (N * sum(x_i^2)) in [0.0, 1.0].
  /// Negative values are clamped to 0.0. Returns 0.0 for empty or all-zero samples.
  template <std::ranges::input_range R>
    requires std::convertible_to<std::ranges::range_value_t<R>, double>
  constexpr double
  JainsFairnessIndex(const R& samples) noexcept
  {
    double sum = 0.0;
    double sumSq = 0.0;
    size_t n = 0;
    for (const auto& raw : samples)
    {
      const double v = std::max(0.0, static_cast<double>(raw));
      sum += v;
      sumSq += v * v;
      ++n;
    }
    if (n == 0 or sumSq <= 0.0)
      return 0.0;
    return (sum * sum) / (static_cast<double>(n) * sumSq);
  }

  inline constexpr double
  JainsFairnessIndex(std::span<const double> samples) noexcept
  {
    return JainsFairnessIndex<std::span<const double>>(samples);
  }

  /// Compute max(x_i) / min(x_i) across positive samples. Returns 0.0 if empty or min <= 0.
  template <std::ranges::input_range R>
    requires std::convertible_to<std::ranges::range_value_t<R>, double>
  constexpr double
  MaxMinRatio(const R& samples) noexcept
  {
    double lo = std::numeric_limits<double>::infinity();
    double hi = 0.0;
    size_t n = 0;
    for (const auto& raw : samples)
    {
      const auto v = static_cast<double>(raw);
      lo = std::min(lo, v);
      hi = std::max(hi, v);
      ++n;
    }
    if (n == 0 or lo <= 0.0)
      return 0.0;
    return hi / lo;
  }

  inline constexpr double
  MaxMinRatio(std::span<const double> samples) noexcept
  {
    return MaxMinRatio<std::span<const double>>(samples);
  }

  /// Compute summary fairness statistics for a set of per-client throughput or delivery samples.
  template <std::ranges::input_range R>
    requires std::convertible_to<std::ranges::range_value_t<R>, double>
  constexpr FairnessSummary
  ComputeFairnessSummary(const R& samples) noexcept
  {
    FairnessSummary out{};
    double sumSq = 0.0;
    double lo = std::numeric_limits<double>::infinity();
    double hi = 0.0;
    for (const auto& raw : samples)
    {
      const double v = std::max(0.0, static_cast<double>(raw));
      out.sum += v;
      sumSq += v * v;
      lo = std::min(lo, v);
      hi = std::max(hi, v);
      ++out.count;
    }
    if (out.count == 0)
      return out;
    out.min = lo;
    out.max = hi;
    if (sumSq > 0.0)
      out.jainsIndex = (out.sum * out.sum) / (static_cast<double>(out.count) * sumSq);
    if (lo > 0.0)
      out.maxMinRatio = hi / lo;
    return out;
  }

  inline constexpr FairnessSummary
  ComputeFairnessSummary(std::span<const double> samples) noexcept
  {
    return ComputeFairnessSummary<std::span<const double>>(samples);
  }

}  // namespace llarp::util
