#include <llarp/crypto/crypto.hpp>
#include <llarp/util/splitmix64.hpp>

#include <catch2/catch.hpp>

#include <array>
#include <cmath>
#include <cstddef>
#include <cstdint>
#include <limits>
#include <unordered_set>

using llarp::util::SplitMix64;
using llarp::util::SplitMix64Combine;

namespace
{
  constexpr size_t kAvalancheTrials = 1024;
  constexpr size_t kFuzzSamples = 8192;
  constexpr size_t kBits = 64;

  // Family-wise conservative bounds for non-deterministic runs (false-positive rate < 1e-6).
  constexpr double kMaxZScore = 6.0;
  constexpr double kChiSquaredSigmaBound = 6.0;

  double
  BinomialZScore(size_t successes, size_t trials, double p = 0.5) noexcept
  {
    const auto n = static_cast<double>(trials);
    const double expected = n * p;
    const double stddev = std::sqrt(n * p * (1.0 - p));
    return (static_cast<double>(successes) - expected) / stddev;
  }

  template <typename PairFn>
  void
  CheckStrictAvalanche(PairFn&& diff_fn)
  {
    double max_abs_z = 0.0;
    double matrix_chi2 = 0.0;

    for (size_t in_bit = 0; in_bit < kBits; ++in_bit)
    {
      const uint64_t mask = uint64_t{1} << in_bit;
      std::array<size_t, kBits> out_flips{};

      for (size_t t = 0; t < kAvalancheTrials; ++t)
      {
        const uint64_t diff = diff_fn(mask);
        for (size_t out_bit = 0; out_bit < kBits; ++out_bit)
          out_flips[out_bit] += static_cast<size_t>((diff >> out_bit) & 1ULL);
      }

      for (size_t out_bit = 0; out_bit < kBits; ++out_bit)
      {
        const double z = BinomialZScore(out_flips[out_bit], kAvalancheTrials);
        max_abs_z = std::max(max_abs_z, std::abs(z));
        matrix_chi2 += z * z;
      }
    }

    constexpr auto df = static_cast<double>(kBits * kBits);
    const double chi2_sd = std::sqrt(2.0 * df);

    INFO("SAC max|z|=" << max_abs_z << " matrix_chi2=" << matrix_chi2 << " (df=" << df << ")");
    REQUIRE(max_abs_z <= kMaxZScore);
    REQUIRE(matrix_chi2 <= df + kChiSquaredSigmaBound * chi2_sd);
  }
}  // namespace

TEST_CASE(
    "SplitMix64 satisfies deterministic and statistical avalanche properties", "[splitmix64][fuzz]")
{
  llarp::CSRNG rng{};

  SECTION("deterministic and collision-free on fuzzed and sequential inputs")
  {
    std::unordered_set<uint64_t> seen;
    seen.reserve(kFuzzSamples + 256);

    const std::array<uint64_t, 5> edges{
        0ULL,
        1ULL,
        std::numeric_limits<uint64_t>::max(),
        uint64_t{1} << 63U,
        0xaaaa'aaaa'aaaa'aaaaULL};
    for (uint64_t x : edges)
    {
      const uint64_t h = SplitMix64(x);
      REQUIRE(SplitMix64(x) == h);
      REQUIRE(seen.insert(h).second);
    }

    for (uint64_t i = 0; i < 128; ++i)
    {
      const uint64_t h = SplitMix64(i + 2);
      REQUIRE(SplitMix64(i + 2) == h);
      REQUIRE(seen.insert(h).second);
    }

    for (size_t i = 0; i < kFuzzSamples; ++i)
    {
      const uint64_t x = rng();
      const uint64_t h = SplitMix64(x);
      REQUIRE(SplitMix64(x) == h);
      seen.insert(h);
    }
    REQUIRE(seen.size() >= kFuzzSamples + edges.size() + 128 - 1);
  }

  SECTION("strict avalanche criterion (64x64 z-scores and matrix chi-squared)")
  {
    CheckStrictAvalanche([&](uint64_t mask) {
      const uint64_t x = rng();
      return SplitMix64(x) ^ SplitMix64(x ^ mask);
    });
  }

  SECTION("balanced output bit distribution on sequential inputs (z-score and chi-squared)")
  {
    std::array<size_t, kBits> ones{};
    const uint64_t base = rng();
    for (uint64_t i = 0; i < kFuzzSamples; ++i)
    {
      const uint64_t h = SplitMix64(base + i);
      for (size_t bit = 0; bit < kBits; ++bit)
        ones[bit] += static_cast<size_t>((h >> bit) & 1ULL);
    }

    double max_abs_z = 0.0;
    double chi2 = 0.0;
    for (size_t bit = 0; bit < kBits; ++bit)
    {
      const double z = BinomialZScore(ones[bit], kFuzzSamples);
      max_abs_z = std::max(max_abs_z, std::abs(z));
      chi2 += z * z;
    }

    constexpr auto df = static_cast<double>(kBits);
    const double chi2_sd = std::sqrt(2.0 * df);
    INFO("bit_balance max|z|=" << max_abs_z << " chi2=" << chi2 << " (df=" << df << ")");
    REQUIRE(max_abs_z <= kMaxZScore);
    REQUIRE(chi2 <= df + kChiSquaredSigmaBound * chi2_sd);
  }
}

TEST_CASE(
    "SplitMix64Combine breaks symmetry and statistically avalanches both inputs",
    "[splitmix64][fuzz]")
{
  llarp::CSRNG rng{};

  SECTION("order-sensitive on distinct fuzzed pairs")
  {
    size_t equal_swaps = 0;
    for (size_t i = 0; i < kFuzzSamples; ++i)
    {
      const uint64_t h1 = rng();
      const uint64_t h2 = rng();
      if (h1 == h2)
        continue;
      if (SplitMix64Combine(h1, h2) == SplitMix64Combine(h2, h1))
        ++equal_swaps;
    }
    REQUIRE(equal_swaps == 0);
  }

  SECTION("breaks XOR symmetry when h1 == h2")
  {
    std::unordered_set<uint64_t> seen;
    seen.reserve(kFuzzSamples + 128);

    const std::array<uint64_t, 4> edges{
        0ULL, 1ULL, std::numeric_limits<uint64_t>::max(), uint64_t{1} << 63U};
    for (uint64_t h : edges)
    {
      const uint64_t combined = SplitMix64Combine(h, h);
      REQUIRE(combined != 0);
      REQUIRE(seen.insert(combined).second);
    }

    for (size_t i = 0; i < kFuzzSamples; ++i)
    {
      const uint64_t h = rng();
      const uint64_t combined = SplitMix64Combine(h, h);
      REQUIRE(combined != 0);
      seen.insert(combined);
    }
    REQUIRE(seen.size() == kFuzzSamples + edges.size());
  }

  SECTION("strict avalanche criterion on h1")
  {
    CheckStrictAvalanche([&](uint64_t mask) {
      const uint64_t h1 = rng();
      const uint64_t h2 = rng();
      return SplitMix64Combine(h1, h2) ^ SplitMix64Combine(h1 ^ mask, h2);
    });
  }

  SECTION("strict avalanche criterion on h2")
  {
    CheckStrictAvalanche([&](uint64_t mask) {
      const uint64_t h1 = rng();
      const uint64_t h2 = rng();
      return SplitMix64Combine(h1, h2) ^ SplitMix64Combine(h1, h2 ^ mask);
    });
  }
}
