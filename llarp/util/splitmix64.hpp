#pragma once

#include <cstdint>

namespace llarp::util
{
  /// Mix a 64-bit value using the SplitMix64 finalizer (Steele et al., OOPSLA 2014).
  /// Non-cryptographic; suitable for spreading entropy across hash bits.
  uint64_t
  SplitMix64(uint64_t x) noexcept;

  /// Combine two 64-bit hash values as SplitMix64(SplitMix64(h1) ^ h2).
  /// Order-sensitive, breaks XOR symmetry (h1 == h2), and provides full bit
  /// avalanche on both inputs.
  uint64_t
  SplitMix64Combine(uint64_t h1, uint64_t h2) noexcept;
}  // namespace llarp::util
