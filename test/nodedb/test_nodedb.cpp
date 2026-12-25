#include <catch2/catch.hpp>

#include <actor_test_util.hpp>

#include <llarp/config/config.hpp>
#include <llarp/router_contact.hpp>
#include <llarp/nodedb.hpp>
#include <llarp/runtime/actor.hpp>

using llarp_nodedb = llarp::NodeDB;

TEST_CASE("FindClosestTo returns correct number of elements", "[nodedb][dht]")
{
  llarp::runtime::Actor actor;
  llarp_nodedb nodeDB{fs::current_path(), actor};

  constexpr uint64_t numRCs = 3;
  for (uint64_t i = 0; i < numRCs; ++i)
  {
    llarp::RouterContact rc;
    rc.pubkey.data()[0] = i;
    llarp::test::run_on(actor, nodeDB.Put(rc));
  }

  REQUIRE(numRCs == llarp::test::run_on(actor, nodeDB.NumLoaded()));

  llarp::dht::Key_t key;

  std::vector<llarp::RouterContact> results =
      llarp::test::run_on(actor, nodeDB.FindManyClosestTo(key, 4));

  // we asked for more entries than nodedb had
  REQUIRE(numRCs == results.size());
}

TEST_CASE("FindClosestTo returns properly ordered set", "[nodedb][dht]")
{
  llarp::runtime::Actor actor;
  llarp_nodedb nodeDB{fs::current_path(), actor};

  // insert some RCs: a < b < c
  llarp::RouterContact a;
  a.pubkey.data()[0] = 1;
  llarp::test::run_on(actor, nodeDB.Put(a));

  llarp::RouterContact b;
  b.pubkey.data()[0] = 2;
  llarp::test::run_on(actor, nodeDB.Put(b));

  llarp::RouterContact c;
  c.pubkey.data()[0] = 3;
  llarp::test::run_on(actor, nodeDB.Put(c));

  REQUIRE(3 == llarp::test::run_on(actor, nodeDB.NumLoaded()));

  llarp::dht::Key_t key;

  std::vector<llarp::RouterContact> results =
      llarp::test::run_on(actor, nodeDB.FindManyClosestTo(key, 2));
  REQUIRE(2 == results.size());

  // we xor'ed with 0x0, so order should be a,b,c
  REQUIRE(a.pubkey == results[0].pubkey);
  REQUIRE(b.pubkey == results[1].pubkey);

  llarp::dht::Key_t compKey;
  compKey.Fill(0xFF);

  results = llarp::test::run_on(actor, nodeDB.FindManyClosestTo(compKey, 2));

  // we xor'ed with 0xF...F, so order should be inverted (c,b,a)
  REQUIRE(c.pubkey == results[0].pubkey);
  REQUIRE(b.pubkey == results[1].pubkey);
}
