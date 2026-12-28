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

TEST_CASE("DrainRoundRobinBuckets skips exhausted buckets instead of revisiting them")
{
  struct Bucket
  {
    int key{};
    size_t remaining{};
  };

  constexpr size_t NumSingletons = 1000;
  constexpr size_t DeepCount = 1000;
  std::vector<Bucket> buckets;
  buckets.reserve(NumSingletons + 1);
  for (size_t i = 0; i < NumSingletons; ++i)
    buckets.push_back(Bucket{.key = static_cast<int>(i), .remaining = 1});
  buckets.push_back(Bucket{.key = static_cast<int>(NumSingletons), .remaining = DeepCount});

  size_t cursor = 0;
  size_t callbacks = 0;
  size_t drained = 0;
  DrainRoundRobinBuckets(
      buckets,
      cursor,
      [](const Bucket& a, const Bucket& b) { return a.key < b.key; },
      [&](Bucket& b) {
        ++callbacks;
        if (b.remaining == 0)
          return false;
        --b.remaining;
        ++drained;
        return b.remaining > 0;
      });

  REQUIRE(drained == NumSingletons + DeepCount);
  REQUIRE(callbacks == NumSingletons + DeepCount);
  REQUIRE(cursor == 1);

  // Single-bucket fast path also advances cursor and drains linearly.
  std::vector<Bucket> single{Bucket{.key = 42, .remaining = 3}};
  callbacks = 0;
  drained = 0;
  DrainRoundRobinBuckets(
      single,
      cursor,
      [](const Bucket& a, const Bucket& b) { return a.key < b.key; },
      [&](Bucket& b) {
        ++callbacks;
        if (b.remaining == 0)
          return false;
        --b.remaining;
        ++drained;
        return b.remaining > 0;
      });
  REQUIRE(drained == 3);
  REQUIRE(callbacks == 3);
  REQUIRE(cursor == 2);
}

TEST_CASE("DrainRoundRobinBuckets and OrderRoundRobinByFlow handle empty, wrap, and custom keys")
{
  struct Bucket
  {
    int key{};
    bool hasItem{false};
  };

  size_t cursor = 7;
  std::vector<Bucket> empty;
  DrainRoundRobinBuckets(
      empty,
      cursor,
      [](const Bucket& a, const Bucket& b) { return a.key < b.key; },
      [](Bucket&) { return false; });
  CHECK(cursor == 7);

  // Buckets whose first step returns false are dropped cleanly while cursor wraps cleanly.
  std::vector<Bucket> mixed{
      {.key = 10, .hasItem = false},
      {.key = 20, .hasItem = true},
      {.key = 30, .hasItem = false},
  };
  std::vector<int> seen;
  DrainRoundRobinBuckets(
      mixed,
      cursor,
      [](const Bucket& a, const Bucket& b) { return a.key < b.key; },
      [&](Bucket& b) {
        if (not b.hasItem)
          return false;
        b.hasItem = false;
        seen.push_back(b.key);
        return false;
      });
  CHECK(seen == std::vector<int>{20});
  CHECK(cursor == 8);

  // Empty and single-element OrderRoundRobinByFlow fast paths.
  std::vector<FlowPacket> noItems;
  CHECK(
      OrderRoundRobinByFlow(
          std::move(noItems),
          cursor,
          [](const FlowPacket& p) { return p.flow; },
          [](const FlowPacket& a, const FlowPacket& b) { return a.seqno < b.seqno; })
          .empty());

  std::vector<FlowPacket> oneItem{{.flow = 5, .seqno = 9, .id = 1}};
  CHECK(
      OrderRoundRobinByFlow(
          std::move(oneItem),
          cursor,
          [](const FlowPacket& p) { return p.flow; },
          [](const FlowPacket& a, const FlowPacket& b) { return a.seqno < b.seqno; })
      == std::vector<FlowPacket>{{.flow = 5, .seqno = 9, .id = 1}});

  // Custom descending keyLess comparator.
  size_t descCursor = 0;
  std::vector<FlowPacket> descInput{
      {.flow = 1, .seqno = 1, .id = 11},
      {.flow = 3, .seqno = 1, .id = 31},
      {.flow = 2, .seqno = 1, .id = 21},
  };
  auto descOrdered = OrderRoundRobinByFlow(
      std::move(descInput),
      descCursor,
      [](const FlowPacket& p) { return p.flow; },
      [](const FlowPacket& a, const FlowPacket& b) { return a.seqno < b.seqno; },
      std::greater<int>{});
  CHECK(
      descOrdered
      == std::vector<FlowPacket>{
          {.flow = 3, .seqno = 1, .id = 31},
          {.flow = 2, .seqno = 1, .id = 21},
          {.flow = 1, .seqno = 1, .id = 11},
      });
}
