#pragma once

#include <llarp/net/ip_range.hpp>

#include <array>

namespace llarp
{
  extern const std::array<IPRange, 7> bogonRanges_v6;
  extern const std::array<IPRange, 15> bogonRanges_v4;
}  // namespace llarp
