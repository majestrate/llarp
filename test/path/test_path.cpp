#include <llarp/crypto/crypto_libsodium.hpp>
#include <llarp/path/path.hpp>
#include <llarp/path/path_context.hpp>
#include <llarp/path/pathset.hpp>
#include <llarp/path/transit_hop.hpp>
#include <llarp/runtime/actor.hpp>
#include <catch2/catch.hpp>

#include <atomic>
#include <chrono>
#include <optional>
#include <span>
#include <thread>

using Path_t   = llarp::path::Path;
using Path_ptr = llarp::path::Path_ptr;
using Set_t    = llarp::path::Path::UniqueEndpointSet_t;
using RC_t     = llarp::RouterContact;

static RC_t
MakeHop(const char name)
{
  RC_t rc;
  rc.pubkey.Fill(name);
  return rc;
}

static Path_ptr
MakePath(std::vector< char > hops)
{
  static llarp::runtime::Actor actor;
  std::vector< RC_t > pathHops;
  for(const auto& hop : hops)
    pathHops.push_back(MakeHop(hop));
  return std::make_shared< Path_t >(
      pathHops, std::weak_ptr<llarp::path::PathSet>{}, 0, "test", actor);
}

namespace
{
  struct StubPathSet final : llarp::path::PathSet
  {
    StubPathSet() : PathSet{1}
    {}

    llarp::path::PathSet_ptr
    GetSelf() override
    {
      return nullptr;
    }
    std::weak_ptr<llarp::path::PathSet>
    GetWeak() override
    {
      return {};
    }
    llarp::runtime::Task<void>
    BuildOne(llarp::path::PathRole) override
    {
      co_return;
    }
    void
    Build(std::vector<RC_t>, llarp::path::PathRole) override
    {}
    void
    HandlePathBuilt(Path_ptr) override
    {}
    llarp_time_t
    Now() const override
    {
      return 0s;
    }
    bool
    Stop() override
    {
      return true;
    }
    bool
    IsStopped() const override
    {
      return false;
    }
    std::string
    Name() const override
    {
      return "stub";
    }
    bool
    ShouldRemove() const override
    {
      return false;
    }
    void
    BlacklistSNode(const llarp::RouterID) override
    {}
    void
    ResetInternalState() override
    {}
    llarp::runtime::Task<void>
    BuildOneAlignedTo(llarp::RouterID) override
    {
      co_return;
    }
    void
    SendPacketToRemote(std::span<const byte_t>, llarp::service::ProtocolType) override
    {}
    llarp::runtime::Task<std::optional<std::vector<RC_t>>>
    GetHopsForBuild() override
    {
      co_return std::nullopt;
    }
  };
}  // namespace

TEST_CASE("PathContext rejects colliding owned and transit path IDs", "[path]")
{
  llarp::runtime::Actor actor;
  actor.start("test-pathid");
  llarp::path::PathContext ctx{nullptr};

  auto owned = MakePath({'a', 'b', 'c', 'd'});
  auto set = std::make_shared<StubPathSet>();
  REQUIRE(ctx.AddOwnPath(set, owned));

  auto hop = std::make_shared<llarp::path::TransitHop>(actor);
  hop->info.txID = owned->TXID();
  hop->info.rxID.Fill(0x42);
  REQUIRE(ctx.HasTransitHop(hop->info));
  REQUIRE_FALSE(ctx.PutTransitHop(hop));

  hop->info.txID.Fill(0x24);
  hop->info.rxID = owned->RXID();
  REQUIRE(ctx.HasTransitHop(hop->info));
  REQUIRE_FALSE(ctx.PutTransitHop(hop));

  hop->info.rxID.Fill(0x43);
  REQUIRE_FALSE(ctx.HasTransitHop(hop->info));
  REQUIRE(ctx.PutTransitHop(hop));
  actor.stop();
}

TEST_CASE("UniqueEndpointSet_t has unique endpoints", "[path]")
{
  Set_t set;
  REQUIRE(set.empty());
  const auto inserted_first =
      set.emplace(MakePath({'a', 'b', 'c', 'd'})).second;
  REQUIRE(inserted_first);
  const auto inserted_again =
      set.emplace(MakePath({'a', 'b', 'c', 'd'})).second;
  REQUIRE(not inserted_again);
  const auto inserted_second =
      set.emplace(MakePath({'d', 'c', 'b', 'a'})).second;
  REQUIRE(inserted_second);
}

namespace
{
  struct RecordingTransitHop final : llarp::path::TransitHop
  {
    explicit RecordingTransitHop(llarp::runtime::Actor& actor) : TransitHop{actor}
    {}

    std::vector<llarp::TunnelNonce> upstream_nonces;
    std::vector<llarp::TunnelNonce> downstream_nonces;
    std::atomic<size_t> upstream_count{0};
    std::atomic<size_t> downstream_count{0};

   protected:
    llarp::runtime::Task<void>
    HandleAllUpstream(std::vector<llarp::RelayUpstreamMessage> msgs, llarp::AbstractRouter*) override
    {
      for (const auto& msg : msgs)
        upstream_nonces.push_back(msg.Y);
      upstream_count.fetch_add(msgs.size(), std::memory_order_release);
      co_return;
    }

    llarp::runtime::Task<void>
    HandleAllDownstream(
        std::vector<llarp::RelayDownstreamMessage> msgs, llarp::AbstractRouter*) override
    {
      for (const auto& msg : msgs)
        downstream_nonces.push_back(msg.Y);
      downstream_count.fetch_add(msgs.size(), std::memory_order_release);
      co_return;
    }
  };

  bool
  WaitForCount(const std::atomic<size_t>& counter, size_t expected)
  {
    const auto deadline = std::chrono::steady_clock::now() + std::chrono::seconds{5};
    while (counter.load(std::memory_order_acquire) < expected)
    {
      if (std::chrono::steady_clock::now() >= deadline)
        return false;
      std::this_thread::sleep_for(std::chrono::milliseconds{1});
    }
    return true;
  }
}  // namespace

TEST_CASE(
    "TransitWorker drops replayed upstream and downstream packets per hop", "[path][bloom-filter]")
{
  llarp::sodium::CryptoLibSodium crypto{};
  llarp::CryptoManager cryptoManager{&crypto};

  llarp::runtime::Actor actor;
  actor.start("test-transit");

  {
    llarp::path::PathContext ctx{nullptr};
    llarp::path::TransitWorker worker{ctx, actor};
    worker.Start(1, 1);

    auto hopA = std::make_shared<RecordingTransitHop>(actor);
    hopA->pathKey.Fill(0x11);
    hopA->nonceXOR.fill(0xaa);
    hopA->info.txID.Fill(0x01);
    hopA->info.rxID.Fill(0x02);

    // Same path IDs as hopA, differing only in pathKey (repeated halves)
    auto hopB = std::make_shared<RecordingTransitHop>(actor);
    hopB->pathKey.Fill(0x22);
    hopB->nonceXOR.fill(0xbb);
    hopB->info.txID.Fill(0x01);
    hopB->info.rxID.Fill(0x02);

    // Same path IDs as hopA, differing only in the upper half of pathKey
    auto hopC = std::make_shared<RecordingTransitHop>(actor);
    hopC->pathKey.Fill(0x11);
    hopC->pathKey.data()[31] = 0x99;
    hopC->nonceXOR.fill(0xcc);
    hopC->info.txID.Fill(0x01);
    hopC->info.rxID.Fill(0x02);

    llarp::TunnelNonce n1{};
    n1.fill(0x55);
    llarp::TunnelNonce n2{};
    n2.fill(0x66);

    const std::vector<byte_t> payload(64, byte_t{0x77});

    // Upstream: first n1 on hopA, duplicate n1 on hopA (dropped), same n1 on hopB & hopC
    // (allowed due to distinct pathKeys), sentinel n2 on hopA (allowed).
    worker.SubmitUpstream(hopA, {payload, n1});
    worker.SubmitUpstream(hopA, {payload, n1});
    worker.SubmitUpstream(hopB, {payload, n1});
    worker.SubmitUpstream(hopC, {payload, n1});
    worker.SubmitUpstream(hopA, {payload, n2});

    REQUIRE(WaitForCount(hopA->upstream_count, 2));
    REQUIRE(WaitForCount(hopB->upstream_count, 1));
    REQUIRE(WaitForCount(hopC->upstream_count, 1));
    REQUIRE(hopA->upstream_count.load() == 2);
    REQUIRE(hopB->upstream_count.load() == 1);
    REQUIRE(hopC->upstream_count.load() == 1);

    // Downstream: same n1 on hopA is allowed in opposite direction, duplicate is dropped,
    // same n1 on hopB & hopC are allowed, sentinel n2 on hopA is allowed.
    worker.SubmitDownstream(hopA, {payload, n1});
    worker.SubmitDownstream(hopA, {payload, n1});
    worker.SubmitDownstream(hopB, {payload, n1});
    worker.SubmitDownstream(hopC, {payload, n1});
    worker.SubmitDownstream(hopA, {payload, n2});

    REQUIRE(WaitForCount(hopA->downstream_count, 2));
    REQUIRE(WaitForCount(hopB->downstream_count, 1));
    REQUIRE(WaitForCount(hopC->downstream_count, 1));
    REQUIRE(hopA->downstream_count.load() == 2);
    REQUIRE(hopB->downstream_count.load() == 1);
    REQUIRE(hopC->downstream_count.load() == 1);
  }

  actor.stop();
}
