#include <catch2/catch.hpp>

#include <llarp/config/config.hpp>
#include <llarp/router_contact.hpp>
#include <llarp/nodedb.hpp>

using llarp_nodedb = llarp::NodeDB;

namespace
{
  template <typename T>
  T
  run_inline(llarp::runtime::Task<T> task)
  {
    auto h = task.release();
    h.resume();
    if constexpr (std::is_void_v<T>)
    {
      h.destroy();
    }
    else
    {
      T result = std::move(h.promise().value.value());
      h.destroy();
      return result;
    }
  }
}  // namespace

TEST_CASE("FindClosestTo returns correct number of elements", "[nodedb][dht]")
{
  llarp_nodedb nodeDB{fs::current_path()};

  constexpr uint64_t numRCs = 3;
  for (uint64_t i = 0; i < numRCs; ++i)
  {
    llarp::RouterContact rc;
    rc.pubkey.data()[0] = i;
    run_inline(nodeDB.Put(rc));
  }

  REQUIRE(numRCs == run_inline(nodeDB.NumLoaded()));

  llarp::dht::Key_t key;

  std::vector<llarp::RouterContact> results = run_inline(nodeDB.FindManyClosestTo(key, 4));

  // we asked for more entries than nodedb had
  REQUIRE(numRCs == results.size());
}

TEST_CASE("FindClosestTo returns properly ordered set", "[nodedb][dht]")
{
  llarp_nodedb nodeDB{fs::current_path()};

  // insert some RCs: a < b < c
  llarp::RouterContact a;
  a.pubkey.data()[0] = 1;
  run_inline(nodeDB.Put(a));

  llarp::RouterContact b;
  b.pubkey.data()[0] = 2;
  run_inline(nodeDB.Put(b));

  llarp::RouterContact c;
  c.pubkey.data()[0] = 3;
  run_inline(nodeDB.Put(c));

  REQUIRE(3 == run_inline(nodeDB.NumLoaded()));

  llarp::dht::Key_t key;

  std::vector<llarp::RouterContact> results = run_inline(nodeDB.FindManyClosestTo(key, 2));
  REQUIRE(2 == results.size());

  // we xor'ed with 0x0, so order should be a,b,c
  REQUIRE(a.pubkey == results[0].pubkey);
  REQUIRE(b.pubkey == results[1].pubkey);

  llarp::dht::Key_t compKey;
  compKey.Fill(0xFF);

  results = run_inline(nodeDB.FindManyClosestTo(compKey, 2));

  // we xor'ed with 0xF...F, so order should be inverted (c,b,a)
  REQUIRE(c.pubkey == results[0].pubkey);
  REQUIRE(b.pubkey == results[1].pubkey);
}
