#include <llarp/consensus/reachability_testing.hpp>

#include <catch2/catch.hpp>

TEST_CASE("reachability_testing schedules, caps, and clears failing nodes", "[consensus]")
{
  llarp::consensus::reachability_testing rt;
  const auto base = llarp::consensus::clock_t::now();

  // Add more failing nodes than MAX_RETESTS_PER_TICK.
  std::vector<llarp::RouterID> nodes;
  constexpr int total_nodes = llarp::consensus::reachability_testing::MAX_RETESTS_PER_TICK + 2;
  for (int i = 0; i < total_nodes; ++i)
  {
    llarp::RouterID id;
    id.Fill(static_cast<byte_t>(0x10 + i));
    nodes.push_back(id);
    rt.add_failing_node(id, i);
  }

  // Duplicate add of an already-failing node must be ignored.
  rt.add_failing_node(nodes[0], 0);

  // Removing a node before it is due prevents it from being returned.
  rt.remove_node_from_failing(nodes[0]);

  // Far in the future, get_failing returns at most MAX_RETESTS_PER_TICK entries.
  const auto far_future = base + 1h;
  const auto batch1 = rt.get_failing(far_future);
  REQUIRE(batch1.size() == llarp::consensus::reachability_testing::MAX_RETESTS_PER_TICK);
  for (const auto& [pk, prev_fails] : batch1)
  {
    CHECK(pk != nodes[0]);
    CHECK(prev_fails >= 1);
  }

  // Second call drains the remaining failing node(s).
  const auto batch2 = rt.get_failing(far_future);
  CHECK(batch2.size() == 1);
  CHECK(rt.get_failing(far_future).empty());

  // Incoming ping and check_incoming_tests handle both healthy and overdue windows cleanly.
  REQUIRE_NOTHROW(rt.incoming_ping(base));
  REQUIRE_NOTHROW(rt.check_incoming_tests(base + 30s));
  REQUIRE_NOTHROW(rt.check_incoming_tests(base + 10min));
}
