#include <llarp/dht/bucket.hpp>
#include <llarp/dht/tx.hpp>

#include <catch2/catch.hpp>

namespace
{
  struct TestNode
  {
    llarp::dht::Key_t ID;

    bool
    operator<(const TestNode& other) const
    {
      return ID < other.ID;
    }
  };

  llarp::dht::Key_t
  makeKey(uint8_t fill, uint8_t lastByte)
  {
    std::array<uint8_t, llarp::dht::Key_t::SIZE> raw{};
    raw.fill(fill);
    raw.back() = lastByte;
    return llarp::dht::Key_t{raw.data()};
  }
}  // namespace

TEST_CASE("DHT Bucket CountExcluding and GetManyNearExcluding with 4 peers including requester")
{
  const auto ourKey = makeKey(0x00, 0x00);
  const auto requester = makeKey(0x00, 0x01);
  const auto peer2 = makeKey(0x00, 0x02);
  const auto peer3 = makeKey(0x00, 0x03);
  const auto peer4 = makeKey(0x00, 0x04);
  const auto target = makeKey(0x00, 0x02);

  llarp::dht::Bucket<TestNode> bucket{ourKey, []() -> uint64_t { return 0; }};
  bucket.PutNode(TestNode{requester});
  bucket.PutNode(TestNode{peer2});
  bucket.PutNode(TestNode{peer3});
  bucket.PutNode(TestNode{peer4});

  const std::set<llarp::dht::Key_t> exclude{ourKey, requester};
  REQUIRE(bucket.size() == 4);
  REQUIRE(bucket.CountExcluding(exclude) == 3);

  std::set<llarp::dht::Key_t> found;
  const size_t want = std::min(bucket.CountExcluding(exclude), size_t{4});
  REQUIRE(want == 3);
  REQUIRE(bucket.GetManyNearExcluding(target, found, want, exclude));
  REQUIRE(found == std::set<llarp::dht::Key_t>{peer2, peer3, peer4});
  REQUIRE(found.count(requester) == 0);
  REQUIRE(found.count(ourKey) == 0);

  // Requesting more than CountExcluding still reports false.
  std::set<llarp::dht::Key_t> tooMany;
  REQUIRE_FALSE(bucket.GetManyNearExcluding(target, tooMany, 4, exclude));
}

TEST_CASE("DHT Bucket CountExcluding handles zero eligible peers and larger buckets")
{
  const auto ourKey = makeKey(0x00, 0x00);
  const auto requester = makeKey(0x00, 0x01);
  const auto target = makeKey(0x00, 0x10);
  const std::set<llarp::dht::Key_t> exclude{ourKey, requester};

  llarp::dht::Bucket<TestNode> bucket{ourKey, []() -> uint64_t { return 0; }};
  bucket.PutNode(TestNode{requester});
  REQUIRE(bucket.CountExcluding(exclude) == 0);

  // Add 5 non-excluded peers; exploratory lookup cap of 4 picks the 4 closest to target.
  const auto p0 = makeKey(0x00, 0x10);  // dist 0x00
  const auto p1 = makeKey(0x00, 0x11);  // dist 0x01
  const auto p2 = makeKey(0x00, 0x12);  // dist 0x02
  const auto p3 = makeKey(0x00, 0x13);  // dist 0x03
  const auto pFar = makeKey(0x00, 0xff);
  bucket.PutNode(TestNode{p0});
  bucket.PutNode(TestNode{p1});
  bucket.PutNode(TestNode{p2});
  bucket.PutNode(TestNode{p3});
  bucket.PutNode(TestNode{pFar});

  REQUIRE(bucket.size() == 6);
  REQUIRE(bucket.CountExcluding(exclude) == 5);

  std::set<llarp::dht::Key_t> found;
  REQUIRE(bucket.GetManyNearExcluding(
      target, found, std::min(bucket.CountExcluding(exclude), size_t{4}), exclude));
  REQUIRE(found == std::set<llarp::dht::Key_t>{p0, p1, p2, p3});
}

TEST_CASE("DHT Bucket FindCloseExcluding handles maximal XOR distance")
{
  llarp::dht::Key_t target{};
  target.Fill(0x00);
  llarp::dht::Key_t opposite{};
  opposite.Fill(0xff);

  llarp::dht::Bucket<TestNode> bucket{target, []() -> uint64_t { return 0; }};
  bucket.PutNode(TestNode{opposite});

  llarp::dht::Key_t closest{};
  REQUIRE(bucket.FindCloseExcluding(target, closest, {}));
  REQUIRE(closest == opposite);
}

TEST_CASE("DHT Bucket FindClosest handles empty bucket and maximal XOR distance")
{
  llarp::dht::Key_t target{};
  target.Fill(0x00);
  llarp::dht::Key_t opposite{};
  opposite.Fill(0xff);

  llarp::dht::Bucket<TestNode> bucket{target, []() -> uint64_t { return 0; }};
  llarp::dht::Key_t closest{};
  closest.Fill(0x42);
  REQUIRE_FALSE(bucket.FindClosest(target, closest));

  bucket.PutNode(TestNode{opposite});
  REQUIRE(bucket.FindClosest(target, closest));
  REQUIRE(closest == opposite);
}

TEST_CASE("dht::TX::Wait clears waiter handle when destroyed while suspended", "[dht][tx]")
{
  struct DummyTX final : llarp::dht::TX<llarp::dht::Key_t, int>
  {
    DummyTX() : TX{llarp::dht::TXOwner{}, llarp::dht::Key_t{}, nullptr}
    {}

    bool
    Validate(const int&) const override
    {
      return true;
    }

    void
    Start(const llarp::dht::TXOwner&) override
    {}

    llarp::runtime::Task<void>
    SendReply() override
    {
      co_return;
    }
  };

  DummyTX tx;
  bool resumed = false;
  auto makeWait = [&tx, &resumed]() -> llarp::runtime::Task<void> {
    co_await tx.Wait();
    resumed = true;
  };
  auto task = makeWait();
  auto h = task.release();
  h.resume();
  REQUIRE_FALSE(resumed);

  // Destroy the suspended coroutine frame before Complete()/Cancel() runs.
  h.destroy();

  REQUIRE_NOTHROW(tx.Complete());
  CHECK_FALSE(resumed);
}
