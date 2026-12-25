#include <llarp/path/path.hpp>
#include <llarp/profiling.hpp>
#include <llarp/runtime/actor.hpp>
#include <llarp/util/time.hpp>
#include <actor_test_util.hpp>

#include <catch2/catch.hpp>

static llarp::RouterID
MakeRouter(const char name)
{
  llarp::RouterID id{};
  id.Fill(name);
  return id;
}

static llarp::path::Path_ptr
MakePath(std::vector<char> hops)
{
  static llarp::runtime::Actor actor;
  std::vector<llarp::RouterContact> pathHops;
  for (const auto& hop : hops)
  {
    llarp::RouterContact rc;
    rc.pubkey.Fill(hop);
    pathHops.push_back(rc);
  }
  return std::make_shared<llarp::path::Path>(
      pathHops, std::weak_ptr<llarp::path::PathSet>{}, 0, "test", actor);
}

TEST_CASE("Unknown routers are not treated as bad", "[profiling]")
{
  llarp::runtime::Actor actor;
  llarp::Profiling profiling{actor};
  profiling.Enable();
  const auto router = MakeRouter('a');

  REQUIRE(not llarp::test::run_on(actor, profiling.IsBadForPath(router)));
  REQUIRE(not llarp::test::run_on(actor, profiling.IsBadForConnect(router)));
  REQUIRE(not llarp::test::run_on(actor, profiling.ShouldPurge(router)));
  REQUIRE(llarp::test::run_on(actor, profiling.NumProfiles()) == 0);
}

TEST_CASE("Repeated hop failures make a router bad for path", "[profiling]")
{
  llarp::runtime::Actor actor;
  llarp::Profiling profiling{actor};
  profiling.Enable();
  const auto router = MakeRouter('b');

  for (int i = 0; i < llarp::Profiling::profiling_chances - 1; ++i)
    llarp::test::run_on(actor, profiling.MarkHopFail(router));

  REQUIRE(not llarp::test::run_on(actor, profiling.IsBadForPath(router)));

  llarp::test::run_on(actor, profiling.MarkHopFail(router));
  REQUIRE(llarp::test::run_on(actor, profiling.IsBadForPath(router)));
  REQUIRE(llarp::test::run_on(actor, profiling.ShouldPurge(router)));
}

TEST_CASE("Repeated connect timeouts make a router bad for connect", "[profiling]")
{
  llarp::runtime::Actor actor;
  llarp::Profiling profiling{actor};
  profiling.Enable();
  const auto router = MakeRouter('c');

  for (int i = 0; i < llarp::Profiling::profiling_chances; ++i)
    llarp::test::run_on(actor, profiling.MarkConnectTimeout(router));

  REQUIRE(llarp::test::run_on(actor, profiling.IsBadForConnect(router)));
  REQUIRE(llarp::test::run_on(actor, profiling.ShouldPurge(router)));
}

TEST_CASE("Path build timeouts mark every hop and become purgeable", "[profiling]")
{
  llarp::runtime::Actor actor;
  llarp::Profiling profiling{actor};
  profiling.Enable();
  auto path = MakePath({'d', 'e', 'f'});

  for (int i = 0; i < llarp::Profiling::profiling_chances + 1; ++i)
    llarp::test::run_on(actor, profiling.MarkPathTimeout(path.get()));

  REQUIRE(llarp::test::run_on(actor, profiling.IsBadForPath(MakeRouter('d'))));
  REQUIRE(llarp::test::run_on(actor, profiling.IsBadForPath(MakeRouter('e'))));
  REQUIRE(llarp::test::run_on(actor, profiling.IsBadForPath(MakeRouter('f'))));
  REQUIRE(llarp::test::run_on(actor, profiling.ShouldPurge(MakeRouter('e'))));
}

TEST_CASE("Disabled profiling never marks routers bad", "[profiling]")
{
  llarp::runtime::Actor actor;
  llarp::Profiling profiling{actor};
  const auto router = MakeRouter('g');

  for (int i = 0; i < 8; ++i)
  {
    llarp::test::run_on(actor, profiling.MarkHopFail(router));
    llarp::test::run_on(actor, profiling.MarkConnectTimeout(router));
  }

  REQUIRE(not llarp::test::run_on(actor, profiling.IsBadForPath(router)));
  REQUIRE(not llarp::test::run_on(actor, profiling.IsBadForConnect(router)));
  REQUIRE(not llarp::test::run_on(actor, profiling.ShouldPurge(router)));
}

TEST_CASE("Tick decays profiles and purges routers whose stats hit zero", "[profiling]")
{
  llarp::runtime::Actor actor;
  llarp::Profiling profiling{actor};
  profiling.Enable();
  const auto router = MakeRouter('h');

  for (int i = 0; i < llarp::Profiling::profiling_chances; ++i)
    llarp::test::run_on(actor, profiling.MarkHopFail(router));

  REQUIRE(llarp::test::run_on(actor, profiling.IsBadForPath(router)));
  REQUIRE(llarp::test::run_on(actor, profiling.NumProfiles()) == 1);

  llarp_time_t now = 31s;
  llarp::test::run_on(actor, profiling.Tick(now));
  REQUIRE(llarp::test::run_on(actor, profiling.NumProfiles()) == 1);
  REQUIRE(not llarp::test::run_on(actor, profiling.IsBadForPath(router)));

  for (int i = 0; i < 8; ++i)
  {
    now += 31s;
    llarp::test::run_on(actor, profiling.Tick(now));
  }

  REQUIRE(llarp::test::run_on(actor, profiling.NumProfiles()) == 0);
  REQUIRE(not llarp::test::run_on(actor, profiling.IsBadForPath(router)));
  REQUIRE(not llarp::test::run_on(actor, profiling.ShouldPurge(router)));
}

TEST_CASE("ClearProfile drops a dead router immediately", "[profiling]")
{
  llarp::runtime::Actor actor;
  llarp::Profiling profiling{actor};
  profiling.Enable();
  const auto router = MakeRouter('i');

  for (int i = 0; i < llarp::Profiling::profiling_chances; ++i)
    llarp::test::run_on(actor, profiling.MarkHopFail(router));

  REQUIRE(llarp::test::run_on(actor, profiling.ShouldPurge(router)));
  llarp::test::run_on(actor, profiling.ClearProfile(router));
  REQUIRE(llarp::test::run_on(actor, profiling.NumProfiles()) == 0);
  REQUIRE(not llarp::test::run_on(actor, profiling.ShouldPurge(router)));
}
