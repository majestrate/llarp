#include <llarp/util/fair_queue.hpp>

#include <catch2/catch.hpp>

#include <cstdint>
#include <vector>

using llarp::util::DrainRoundRobinBuckets;
using llarp::util::OrderRoundRobinByFlow;

namespace
{
  struct FlowPacket
  {
    int flow{};
    uint64_t seqno{};
    int id{};

    bool
    operator==(const FlowPacket&) const = default;
  };
}  // namespace

TEST_CASE("OrderRoundRobinByFlow interleaves staggered-seqno flows without starvation")
{
  size_t cursor = 0;
  // Flow 1 has high seqnos (warmed-up older client); Flow 2 has low seqnos (brand-new client).
  std::vector<FlowPacket> input{
      {.flow = 2, .seqno = 3, .id = 23},
      {.flow = 1, .seqno = 50002, .id = 12},
      {.flow = 2, .seqno = 1, .id = 21},
      {.flow = 1, .seqno = 50000, .id = 10},
      {.flow = 1, .seqno = 50001, .id = 11},
      {.flow = 2, .seqno = 2, .id = 22},
  };

  auto ordered = OrderRoundRobinByFlow(
      std::move(input),
      cursor,
      [](const FlowPacket& p) { return p.flow; },
      [](const FlowPacket& a, const FlowPacket& b) { return a.seqno < b.seqno; });

  // Flow 1 and Flow 2 interleave 1:1 while preserving ascending seqno within each flow.
  const std::vector<FlowPacket> expected{
      {.flow = 1, .seqno = 50000, .id = 10},
      {.flow = 2, .seqno = 1, .id = 21},
      {.flow = 1, .seqno = 50001, .id = 11},
      {.flow = 2, .seqno = 2, .id = 22},
      {.flow = 1, .seqno = 50002, .id = 12},
      {.flow = 2, .seqno = 3, .id = 23},
  };
  REQUIRE(ordered == expected);

  // Next call rotates starting flow so Flow 2 goes first.
  std::vector<FlowPacket> round2{
      {.flow = 1, .seqno = 50003, .id = 13},
      {.flow = 2, .seqno = 4, .id = 24},
  };
  auto ordered2 = OrderRoundRobinByFlow(
      std::move(round2),
      cursor,
      [](const FlowPacket& p) { return p.flow; },
      [](const FlowPacket& a, const FlowPacket& b) { return a.seqno < b.seqno; });
  REQUIRE(
      ordered2
      == std::vector<FlowPacket>{
          {.flow = 2, .seqno = 4, .id = 24},
          {.flow = 1, .seqno = 50003, .id = 13},
      });
}

TEST_CASE("OrderRoundRobinByFlow preserves FIFO order for equal seqno within a flow")
{
  size_t cursor = 0;
  std::vector<FlowPacket> input{
      {.flow = 1, .seqno = 0, .id = 1},
      {.flow = 1, .seqno = 0, .id = 2},
      {.flow = 1, .seqno = 0, .id = 3},
  };
  auto ordered = OrderRoundRobinByFlow(
      std::move(input),
      cursor,
      [](const FlowPacket& p) { return p.flow; },
      [](const FlowPacket& a, const FlowPacket& b) { return a.seqno < b.seqno; });
  REQUIRE(
      ordered
      == std::vector<FlowPacket>{
          {.flow = 1, .seqno = 0, .id = 1},
          {.flow = 1, .seqno = 0, .id = 2},
          {.flow = 1, .seqno = 0, .id = 3},
      });
}

TEST_CASE("DrainRoundRobinBuckets rotates starting bucket and drains uneven buckets cleanly")
{
  struct Bucket
  {
    int key{};
    std::vector<int> vals;
    size_t idx{0};
  };

  size_t cursor = 1;  // Start at second sorted bucket (key=2)
  std::vector<Bucket> buckets{
      {.key = 3, .vals = {30}},
      {.key = 1, .vals = {10, 11, 12}},
      {.key = 2, .vals = {20, 21}},
  };

  std::vector<int> out;
  DrainRoundRobinBuckets(
      buckets,
      cursor,
      [](const Bucket& a, const Bucket& b) { return a.key < b.key; },
      [&](Bucket& b) {
        if (b.idx >= b.vals.size())
          return false;
        out.push_back(b.vals[b.idx++]);
        return b.idx < b.vals.size();
      });

  REQUIRE(out == std::vector<int>{20, 30, 10, 21, 11, 12});
  REQUIRE(cursor == 2);
}
