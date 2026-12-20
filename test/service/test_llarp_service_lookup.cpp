#include <llarp/service/lookup.hpp>

#include <catch2/catch.hpp>

TEST_CASE("IServiceLookup ComputeTimeLeft", "[service]")
{
  using namespace std::chrono_literals;
  const auto created = 1000ms;
  const auto timeout = 50s;

  REQUIRE(llarp::service::IServiceLookup::ComputeTimeLeft(created, timeout, created) == timeout);
  REQUIRE(llarp::service::IServiceLookup::ComputeTimeLeft(created, timeout, created + 10s) == 40s);
  REQUIRE(llarp::service::IServiceLookup::ComputeTimeLeft(created, timeout, created + timeout) == 0s);
  REQUIRE(
      llarp::service::IServiceLookup::ComputeTimeLeft(created, timeout, created + timeout + 1s)
      == 0s);
}
