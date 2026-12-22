#include <llarp/link/factory.hpp>

#include <catch2/catch.hpp>

TEST_CASE("LinkFactory maps iwp dialect")
{
  REQUIRE(llarp::LinkFactory::TypeFromName("iwp") == llarp::LinkFactory::LinkType::eLinkIWP);
  REQUIRE(llarp::LinkFactory::NameFromType(llarp::LinkFactory::LinkType::eLinkIWP) == "iwp");
}
