#include <llarp/util/fairness_metrics.hpp>

#include <catch2/catch.hpp>

#include <array>
#include <vector>

using llarp::util::ComputeFairnessSummary;
using llarp::util::JainsFairnessIndex;
using llarp::util::MaxMinRatio;

TEST_CASE("Fairness metrics handle empty, single, and zero samples", "[util][fairness]")
{
  const std::vector<double> empty;
  REQUIRE(JainsFairnessIndex(empty) == 0.0);
  REQUIRE(MaxMinRatio(empty) == 0.0);

  const auto emptySummary = ComputeFairnessSummary(empty);
  REQUIRE(emptySummary.count == 0);
  REQUIRE(emptySummary.jainsIndex == 0.0);
  REQUIRE(emptySummary.maxMinRatio == 0.0);

  const std::array<double, 3> zeros{0.0, 0.0, 0.0};
  REQUIRE(JainsFairnessIndex(zeros) == 0.0);
  REQUIRE(MaxMinRatio(zeros) == 0.0);

  const std::array<double, 1> single{125.5};
  REQUIRE(JainsFairnessIndex(single) == Approx(1.0));
  REQUIRE(MaxMinRatio(single) == Approx(1.0));
}

TEST_CASE("Fairness metrics evaluate equal and skewed allocations accurately", "[util][fairness]")
{
  const std::array<double, 4> equal{70.0, 70.0, 70.0, 70.0};
  const auto eqSummary = ComputeFairnessSummary(equal);
  REQUIRE(eqSummary.count == 4);
  REQUIRE(eqSummary.jainsIndex == Approx(1.0));
  REQUIRE(eqSummary.maxMinRatio == Approx(1.0));
  REQUIRE(eqSummary.sum == Approx(280.0));
  REQUIRE(eqSummary.min == Approx(70.0));
  REQUIRE(eqSummary.max == Approx(70.0));

  // Known b91a181d2 N=4 W=4 baseline: 20.2 / 37.5 / 168.2 / 62.5 Mbps.
  const std::array<double, 4> skewed{20.2, 37.5, 168.2, 62.5};
  const auto skSummary = ComputeFairnessSummary(skewed);
  REQUIRE(skSummary.count == 4);
  REQUIRE(skSummary.jainsIndex == Approx(0.6143).margin(0.005));
  REQUIRE(skSummary.maxMinRatio == Approx(168.2 / 20.2).margin(0.01));
  REQUIRE(skSummary.sum == Approx(288.4));

  // Extreme 2-client starvation approaches 1/N = 0.5.
  const std::array<double, 2> starved{0.0, 250.0};
  REQUIRE(JainsFairnessIndex(starved) == Approx(0.5));
  REQUIRE(MaxMinRatio(starved) == 0.0);

  // Negative samples are clamped to 0.0 in JFI and summary, and yield 0.0 MaxMinRatio.
  const std::array<double, 2> withNeg{-10.0, 100.0};
  CHECK(JainsFairnessIndex(withNeg) == Approx(0.5));
  CHECK(MaxMinRatio(withNeg) == 0.0);
  const auto negSummary = ComputeFairnessSummary(withNeg);
  CHECK(negSummary.jainsIndex == Approx(0.5));
  CHECK(negSummary.maxMinRatio == 0.0);
  CHECK(negSummary.min == 0.0);
  CHECK(negSummary.max == 100.0);
  CHECK(negSummary.sum == 100.0);
}
