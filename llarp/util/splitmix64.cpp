#include <llarp/util/splitmix64.hpp>

namespace llarp::util
{
  namespace
  {
    // floor(2^64 / phi)
    constexpr uint64_t GoldenRatio = 0x9e3779b97f4a7c15ULL;
  }  // namespace

  uint64_t
  SplitMix64(uint64_t x) noexcept
  {
    x += GoldenRatio;
    x = (x ^ (x >> 30U)) * 0xbf58476d1ce4e5b9ULL;
    x = (x ^ (x >> 27U)) * 0x94d049bb133111ebULL;
    return x ^ (x >> 31U);
  }

  uint64_t
  SplitMix64Combine(uint64_t h1, uint64_t h2) noexcept
  {
    return SplitMix64(SplitMix64(h1) ^ h2);
  }
}  // namespace llarp::util
