#include <llarp/constants/proto.hpp>
#include <llarp/router_contact.hpp>
#include <llarp/router_version.hpp>

#include <catch2/catch.hpp>

TEST_CASE("Hop stats support follows advertised router version", "[rc]")
{
  llarp::RouterContact rc;
  REQUIRE(not rc.SupportsHopStats());

  rc.routerVersion = llarp::RouterVersion({0, 12, 1}, llarp::constants::proto_version);
  REQUIRE(not rc.SupportsHopStats());

  rc.routerVersion = llarp::RouterVersion({0, 13, 0}, llarp::constants::proto_version);
  REQUIRE(rc.SupportsHopStats());

  rc.routerVersion = llarp::RouterVersion({0, 13, 1}, llarp::constants::proto_version);
  REQUIRE(rc.SupportsHopStats());
}
