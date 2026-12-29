#include <actor_test_util.hpp>
#include <llarp_test.hpp>
#include <test_router_harness.hpp>
#include <llarp/crypto/crypto_libsodium.hpp>
#include <llarp/path/path.hpp>
#include <llarp/path/path_context.hpp>
#include <llarp/path/transit_hop.hpp>
#include <llarp/runtime/actor.hpp>
#include <llarp/serialize.hpp>
#include <catch2/catch.hpp>

#include <algorithm>
#include <array>
#include <atomic>
#include <chrono>
#include <coroutine>
#include <cstdint>
#include <cstring>
#include <functional>
#include <stdexcept>
#include <thread>
#include <utility>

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

TEST_CASE("DHT-only paths are not selected as any-role paths", "[path]")
{
  llarp::runtime::Actor actor;
  std::vector<RC_t> hops{MakeHop('a'), MakeHop('b')};
  auto intro = std::make_shared<Path_t>(
      hops, std::weak_ptr<llarp::path::PathSet>{}, llarp::path::ePathRoleIntro, "intro", actor);
  auto probe = std::make_shared<Path_t>(
      hops, std::weak_ptr<llarp::path::PathSet>{}, llarp::path::ePathRoleDHT, "probe", actor);

  REQUIRE(intro->SupportsAllRoles(llarp::path::ePathRoleIntro));
  REQUIRE(intro->SupportsAnyRoles(llarp::path::ePathRoleAny));
  REQUIRE(intro->SupportsAnyRoles(llarp::path::ePathRoleDHT));
  REQUIRE(not probe->SupportsAllRoles(llarp::path::ePathRoleIntro));
  REQUIRE(not probe->SupportsAnyRoles(llarp::path::ePathRoleAny));
  REQUIRE(probe->SupportsAnyRoles(llarp::path::ePathRoleDHT));
  REQUIRE(probe->SupportsAllRoles(llarp::path::ePathRoleDHT));
  REQUIRE(not intro->SupportsAllRoles(llarp::path::ePathRoleDHT));
  REQUIRE(not probe->SupportsAnyRoles(llarp::path::ePathRoleExit));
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
    std::vector<uint64_t> upstream_versions;
    std::vector<uint64_t> downstream_versions;
    std::atomic<size_t> upstream_count{0};
    std::atomic<size_t> downstream_count{0};

   protected:
    llarp::runtime::Task<void>
    HandleAllUpstream(std::vector<llarp::RelayUpstreamMessage> msgs, llarp::AbstractRouter*) override
    {
      for (const auto& msg : msgs)
      {
        upstream_nonces.push_back(msg.Y);
        upstream_versions.push_back(msg.version);
      }
      upstream_count.fetch_add(msgs.size(), std::memory_order_release);
      co_return;
    }

    llarp::runtime::Task<void>
    HandleAllDownstream(
        std::vector<llarp::RelayDownstreamMessage> msgs, llarp::AbstractRouter*) override
    {
      for (const auto& msg : msgs)
      {
        downstream_nonces.push_back(msg.Y);
        downstream_versions.push_back(msg.version);
      }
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

TEST_CASE(
    "Relay v1 omits TunnelNonce last byte from XOR and gates on router version >= 0.13.0",
    "[path][ecn]")
{
  llarp::sodium::CryptoLibSodium crypto{};
  llarp::CryptoManager cryptoManager{&crypto};

  SECTION("Path::SupportsRelayECN requires every hop >= 0.13.0")
  {
    llarp::runtime::Actor actor;
    auto make_rc = [](char id, std::optional<llarp::RouterVersion::Version_t> ver) {
      RC_t rc = MakeHop(id);
      if (ver)
        rc.routerVersion = llarp::RouterVersion{*ver, llarp::constants::proto_version};
      return rc;
    };

    const std::vector<RC_t> all_new{
        make_rc('a', llarp::RouterVersion::Version_t{{0, 13, 0}}),
        make_rc('b', llarp::RouterVersion::Version_t{{0, 13, 1}}),
        make_rc('c', llarp::RouterVersion::Version_t{{1, 0, 0}})};
    auto path_new = std::make_shared<Path_t>(
        all_new, std::weak_ptr<llarp::path::PathSet>{}, 0, "new", actor);
    CHECK(path_new->SupportsRelayECN());
    CHECK(path_new->RelayMessageVersion() == llarp::RELAY_VERSION_ECN);

    const std::vector<RC_t> mixed_old{
        make_rc('a', llarp::RouterVersion::Version_t{{0, 13, 0}}),
        make_rc('b', llarp::RouterVersion::Version_t{{0, 12, 9}}),
        make_rc('c', llarp::RouterVersion::Version_t{{0, 13, 0}})};
    auto path_old = std::make_shared<Path_t>(
        mixed_old, std::weak_ptr<llarp::path::PathSet>{}, 0, "old", actor);
    CHECK_FALSE(path_old->SupportsRelayECN());
    CHECK(path_old->RelayMessageVersion() == llarp::RELAY_VERSION_LEGACY);

    const std::vector<RC_t> missing_ver{
        make_rc('a', llarp::RouterVersion::Version_t{{0, 13, 0}}), make_rc('b', std::nullopt)};
    auto path_missing = std::make_shared<Path_t>(
        missing_ver, std::weak_ptr<llarp::path::PathSet>{}, 0, "missing", actor);
    CHECK_FALSE(path_missing->SupportsRelayECN());
    CHECK(path_missing->RelayMessageVersion() == llarp::RELAY_VERSION_LEGACY);
  }

  SECTION("RelayUpstreamMessage and RelayDownstreamMessage round-trip v0 and v1, reject v2")
  {
    std::array<byte_t, 512> buf{};
    for (uint64_t ver : {llarp::RELAY_VERSION_LEGACY, llarp::RELAY_VERSION_ECN})
    {
      llarp::RelayUpstreamMessage up{};
      up.version = ver;
      up.pathid.Fill(0x33);
      up.Y.fill(0x44);
      llarp::SetTunnelNonceFlags(up.Y, llarp::ClearTunnelECNCE());
      for (size_t i = llarp::TUNNEL_NONCE_TRAILING_OFFSET; i < llarp::TUNNEL_NONCE_FLAGS_INDEX; ++i)
        CHECK(up.Y[i] == byte_t{0x00U});
      CHECK(up.Y[llarp::TUNNEL_NONCE_FLAGS_INDEX] == byte_t{0x00U});
      std::vector<byte_t> payload(32, byte_t{0x55});
      up.X = payload;

      auto out = std::span<byte_t>{buf};
      llarp::serialize::Encode(out, up);
      auto encoded = llarp::span_consumed(std::span<byte_t>{buf}, out);
      REQUIRE(encoded.back() == byte_t{'e'});
      CHECK(encoded[encoded.size() - 2] == byte_t{0x00U});

      llarp::RelayUpstreamMessage up_dec{};
      auto in = std::span<const byte_t>{encoded};
      llarp::serialize::Decode(in, up_dec);
      CHECK(up_dec.version == ver);
      CHECK(up_dec.Y == up.Y);
      CHECK(up_dec.pathid == up.pathid);

      llarp::RelayDownstreamMessage down{};
      down.version = ver;
      down.pathid.Fill(0x66);
      down.Y.fill(0x77);
      llarp::SetTunnelNonceFlags(down.Y, llarp::MarkTunnelECNCE());
      for (size_t i = llarp::TUNNEL_NONCE_TRAILING_OFFSET; i < llarp::TUNNEL_NONCE_FLAGS_INDEX; ++i)
        CHECK(down.Y[i] == byte_t{0x00U});
      CHECK(down.Y[llarp::TUNNEL_NONCE_FLAGS_INDEX] == byte_t{0x80U});
      down.X = payload;

      out = std::span<byte_t>{buf};
      llarp::serialize::Encode(out, down);
      encoded = llarp::span_consumed(std::span<byte_t>{buf}, out);
      REQUIRE(encoded.back() == byte_t{'e'});
      CHECK(encoded[encoded.size() - 2] == byte_t{0x80U});

      llarp::RelayDownstreamMessage down_dec{};
      in = std::span<const byte_t>{encoded};
      llarp::serialize::Decode(in, down_dec);
      CHECK(down_dec.version == ver);
      CHECK(down_dec.Y == down.Y);
      CHECK(down_dec.pathid == down.pathid);
    }

    llarp::RelayUpstreamMessage bad{};
    bad.version = 2;
    bad.pathid.Fill(0x11);
    bad.Y.fill(0x22);
    auto out = std::span<byte_t>{buf};
    llarp::serialize::Encode(out, bad);
    auto encoded = llarp::span_consumed(std::span<byte_t>{buf}, out);
    llarp::RelayUpstreamMessage bad_dec{};
    auto in = std::span<const byte_t>{encoded};
    CHECK_THROWS(llarp::serialize::Decode(in, bad_dec));

    // Omitting "v" must decode as implicit legacy v=0 for both upstream and downstream messages.
    {
      llarp::PathID_t pid{};
      pid.Fill(0x88);
      llarp::TunnelNonce nonce{};
      nonce.fill(0x99);
      const std::vector<byte_t> payload(32, byte_t{0xAA});

      {
        llarp::bt_dict_producer dict{};
        dict.append("a", "u");
        dict.append("p", std::span<const byte_t>{pid});
        dict.append("x", std::span<const byte_t>{payload});
        dict.append("y", std::span<const byte_t>{nonce});
        const auto raw = dict.view();
        llarp::RelayUpstreamMessage dec{};
        dec.version = llarp::RELAY_VERSION_ECN;
        auto in_raw = std::span<const byte_t>{
            reinterpret_cast<const byte_t*>(raw.data()), raw.size()};
        llarp::serialize::Decode(in_raw, dec);
        CHECK(dec.version == llarp::RELAY_VERSION_LEGACY);
        CHECK(dec.pathid == pid);
        CHECK(dec.Y == nonce);
      }
      {
        llarp::bt_dict_producer dict{};
        dict.append("a", "d");
        dict.append("p", std::span<const byte_t>{pid});
        dict.append("x", std::span<const byte_t>{payload});
        dict.append("y", std::span<const byte_t>{nonce});
        const auto raw = dict.view();
        llarp::RelayDownstreamMessage dec{};
        dec.version = llarp::RELAY_VERSION_ECN;
        auto in_raw = std::span<const byte_t>{
            reinterpret_cast<const byte_t*>(raw.data()), raw.size()};
        llarp::serialize::Decode(in_raw, dec);
        CHECK(dec.version == llarp::RELAY_VERSION_LEGACY);
        CHECK(dec.pathid == pid);
        CHECK(dec.Y == nonce);
      }
    }
  }

  SECTION("CanonicalizeTunnelNonceFlags preserves only MSB CE bit and zeroes bits [6:0]")
  {
    CHECK(llarp::CanonicalizeTunnelNonceFlags(0x00U) == byte_t{0x00U});
    CHECK(llarp::CanonicalizeTunnelNonceFlags(0x5AU) == byte_t{0x00U});
    CHECK(llarp::CanonicalizeTunnelNonceFlags(0x7FU) == byte_t{0x00U});
    CHECK(llarp::CanonicalizeTunnelNonceFlags(0x80U) == byte_t{0x80U});
    CHECK(llarp::CanonicalizeTunnelNonceFlags(0xA5U) == byte_t{0x80U});
    CHECK(llarp::CanonicalizeTunnelNonceFlags(0xFFU) == byte_t{0x80U});
    CHECK_FALSE(llarp::IsTunnelECNMarked(byte_t{0x00U}));
    CHECK(llarp::IsTunnelECNMarked(byte_t{0x80U}));

    llarp::TunnelNonce n{};
    n.fill(0xABU);
    llarp::NormalizeTunnelNonce(n, llarp::RELAY_VERSION_ECN);
    for (size_t i = 0; i < llarp::TUNNEL_NONCE_TRAILING_OFFSET; ++i)
      CHECK(n[i] == byte_t{0xABU});
    for (size_t i = llarp::TUNNEL_NONCE_TRAILING_OFFSET; i < llarp::TUNNEL_NONCE_FLAGS_INDEX; ++i)
      CHECK(n[i] == byte_t{0x00U});
    CHECK(n[llarp::TUNNEL_NONCE_FLAGS_INDEX] == byte_t{0x80U});

    n.fill(0xABU);
    llarp::NormalizeTunnelNonce(n, llarp::RELAY_VERSION_LEGACY);
    for (size_t i = 0; i < llarp::TUNNEL_NONCE_TRAILING_OFFSET; ++i)
      CHECK(n[i] == byte_t{0xABU});
    for (size_t i = llarp::TUNNEL_NONCE_TRAILING_OFFSET; i < TUNNONCESIZE; ++i)
      CHECK(n[i] == byte_t{0x00U});
  }

  SECTION(
      "TransitWorker normalizes trailing Y[24..31] to zero (preserving MSB CE on v1) and blocks "
      "replays mutating any byte in Y[24..31]")
  {
    llarp::runtime::Actor actor;
    actor.start("test-transit-v1");
    {
      llarp::path::PathContext ctx{nullptr};
      llarp::path::TransitWorker worker{ctx, actor};
      worker.Start(1, 1);

      auto hop = std::make_shared<RecordingTransitHop>(actor);
      hop->pathKey.Fill(0x31);
      hop->nonceXOR.fill(0xAA);
      hop->info.txID.Fill(0x10);
      hop->info.rxID.Fill(0x20);

      llarp::TunnelNonce v1_nonce{};
      v1_nonce.fill(0x55);
      // Simulate a relay tagging Y[24..30] and lower reserved bits [6:0] with MSB=0:
      // TransitWorker must zero Y[24..30] and Y[31][6:0] (leaving Y[31] == 0x00).
      v1_nonce[llarp::TUNNEL_NONCE_FLAGS_INDEX] = byte_t{0x12U};

      llarp::TunnelNonce v1_replay_flipped = v1_nonce;
      llarp::SetTunnelNonceFlags(v1_replay_flipped, llarp::MarkTunnelECNCE());

      llarp::TunnelNonce v1_replay_tagged = v1_nonce;
      v1_replay_tagged[llarp::TUNNEL_NONCE_TRAILING_OFFSET] ^= byte_t{0xFFU};

      llarp::TunnelNonce v1_ce_nonce{};
      v1_ce_nonce.fill(0x44);
      v1_ce_nonce[llarp::TUNNEL_NONCE_FLAGS_INDEX] = byte_t{0xA5U};

      llarp::TunnelNonce v0_nonce{};
      v0_nonce.fill(0x66);
      v0_nonce[llarp::TUNNEL_NONCE_FLAGS_INDEX] = byte_t{0x92U};

      llarp::TunnelNonce v0_replay_tagged = v0_nonce;
      v0_replay_tagged[llarp::TUNNEL_NONCE_TRAILING_OFFSET + 3] ^= byte_t{0x3CU};

      const std::vector<byte_t> payload(64, byte_t{0x77});

      worker.SubmitUpstream(
          hop, {.payload = payload, .nonce = v1_nonce, .version = llarp::RELAY_VERSION_ECN});
      worker.SubmitUpstream(
          hop,
          {.payload = payload, .nonce = v1_replay_flipped, .version = llarp::RELAY_VERSION_ECN});
      worker.SubmitUpstream(
          hop,
          {.payload = payload, .nonce = v1_replay_tagged, .version = llarp::RELAY_VERSION_ECN});
      worker.SubmitUpstream(
          hop, {.payload = payload, .nonce = v1_ce_nonce, .version = llarp::RELAY_VERSION_ECN});
      worker.SubmitUpstream(
          hop, {.payload = payload, .nonce = v0_nonce, .version = llarp::RELAY_VERSION_LEGACY});
      worker.SubmitUpstream(
          hop,
          {.payload = payload, .nonce = v0_replay_tagged, .version = llarp::RELAY_VERSION_LEGACY});

      REQUIRE(WaitForCount(hop->upstream_count, 3));
      REQUIRE(hop->upstream_nonces.size() == 3);
      REQUIRE(hop->upstream_versions.size() == 3);
      // v1 CE=0: bytes [0..23] XORed, bytes [24..31] zeroed; both mutated replays dropped!
      CHECK(hop->upstream_versions[0] == llarp::RELAY_VERSION_ECN);
      CHECK(hop->upstream_nonces[0][0] == byte_t{0x55U ^ 0xAAU});
      CHECK(hop->upstream_nonces[0][23] == byte_t{0x55U ^ 0xAAU});
      for (size_t i = llarp::TUNNEL_NONCE_TRAILING_OFFSET; i < TUNNONCESIZE; ++i)
        CHECK(hop->upstream_nonces[0][i] == byte_t{0x00U});
      // v1 CE=1: bytes [0..23] XORed, bytes [24..30] zeroed, byte 31 == 0x80.
      CHECK(hop->upstream_versions[1] == llarp::RELAY_VERSION_ECN);
      CHECK(hop->upstream_nonces[1][0] == byte_t{0x44U ^ 0xAAU});
      CHECK(hop->upstream_nonces[1][23] == byte_t{0x44U ^ 0xAAU});
      for (size_t i = llarp::TUNNEL_NONCE_TRAILING_OFFSET; i < llarp::TUNNEL_NONCE_FLAGS_INDEX; ++i)
        CHECK(hop->upstream_nonces[1][i] == byte_t{0x00U});
      CHECK(hop->upstream_nonces[1][31] == byte_t{0x80U});
      // v0: bytes [0..23] XORed, bytes [24..31] zeroed (blocks downgrade tagging); replay dropped!
      CHECK(hop->upstream_versions[2] == llarp::RELAY_VERSION_LEGACY);
      CHECK(hop->upstream_nonces[2][0] == byte_t{0x66U ^ 0xAAU});
      CHECK(hop->upstream_nonces[2][23] == byte_t{0x66U ^ 0xAAU});
      for (size_t i = llarp::TUNNEL_NONCE_TRAILING_OFFSET; i < TUNNONCESIZE; ++i)
        CHECK(hop->upstream_nonces[2][i] == byte_t{0x00U});

      worker.SubmitDownstream(
          hop, {.payload = payload, .nonce = v1_nonce, .version = llarp::RELAY_VERSION_ECN});
      worker.SubmitDownstream(
          hop,
          {.payload = payload, .nonce = v1_replay_flipped, .version = llarp::RELAY_VERSION_ECN});
      worker.SubmitDownstream(
          hop,
          {.payload = payload, .nonce = v1_replay_tagged, .version = llarp::RELAY_VERSION_ECN});
      worker.SubmitDownstream(
          hop, {.payload = payload, .nonce = v1_ce_nonce, .version = llarp::RELAY_VERSION_ECN});
      worker.SubmitDownstream(
          hop, {.payload = payload, .nonce = v0_nonce, .version = llarp::RELAY_VERSION_LEGACY});
      worker.SubmitDownstream(
          hop,
          {.payload = payload, .nonce = v0_replay_tagged, .version = llarp::RELAY_VERSION_LEGACY});

      REQUIRE(WaitForCount(hop->downstream_count, 3));
      REQUIRE(hop->downstream_nonces.size() == 3);
      CHECK(hop->downstream_versions[0] == llarp::RELAY_VERSION_ECN);
      CHECK(hop->downstream_nonces[0][0] == byte_t{0x55U ^ 0xAAU});
      CHECK(hop->downstream_nonces[0][23] == byte_t{0x55U ^ 0xAAU});
      for (size_t i = llarp::TUNNEL_NONCE_TRAILING_OFFSET; i < TUNNONCESIZE; ++i)
        CHECK(hop->downstream_nonces[0][i] == byte_t{0x00U});
      CHECK(hop->downstream_versions[1] == llarp::RELAY_VERSION_ECN);
      for (size_t i = llarp::TUNNEL_NONCE_TRAILING_OFFSET; i < llarp::TUNNEL_NONCE_FLAGS_INDEX; ++i)
        CHECK(hop->downstream_nonces[1][i] == byte_t{0x00U});
      CHECK(hop->downstream_nonces[1][31] == byte_t{0x80U});
      CHECK(hop->downstream_versions[2] == llarp::RELAY_VERSION_LEGACY);
      for (size_t i = llarp::TUNNEL_NONCE_TRAILING_OFFSET; i < TUNNONCESIZE; ++i)
        CHECK(hop->downstream_nonces[2][i] == byte_t{0x00U});
    }
    actor.stop();
  }
}

namespace
{
  struct CoroutineGate
  {
    std::coroutine_handle<> handle{};
    std::atomic<bool> waiting{false};

    struct Awaiter
    {
      CoroutineGate& gate;

      bool
      await_ready() const noexcept
      {
        return false;
      }

      void
      await_suspend(std::coroutine_handle<> h) noexcept
      {
        gate.handle = h;
        gate.waiting.store(true, std::memory_order_release);
      }

      void
      await_resume() const noexcept
      {}
    };

    Awaiter
    wait() noexcept
    {
      return Awaiter{*this};
    }

    void
    release() noexcept
    {
      waiting.store(false, std::memory_order_release);
      if (auto h = std::exchange(handle, std::coroutine_handle<>{}))
        h.resume();
    }
  };

  bool
  WaitForFlag(const std::atomic<bool>& flag)
  {
    const auto deadline = std::chrono::steady_clock::now() + std::chrono::seconds{5};
    while (not flag.load(std::memory_order_acquire))
    {
      if (std::chrono::steady_clock::now() >= deadline)
        return false;
      std::this_thread::sleep_for(std::chrono::milliseconds{1});
    }
    return true;
  }

  struct ThrowingTransitHop final : llarp::path::TransitHop
  {
    explicit ThrowingTransitHop(llarp::runtime::Actor& actor) : TransitHop{actor}
    {}

    std::atomic<size_t> calls{0};
    std::atomic<size_t> succeeded{0};
    std::atomic<bool> threw{false};

   protected:
    llarp::runtime::Task<void>
    HandleAllUpstream(std::vector<llarp::RelayUpstreamMessage> msgs, llarp::AbstractRouter*) override
    {
      if (calls.fetch_add(1, std::memory_order_acq_rel) == 0)
      {
        threw.store(true, std::memory_order_release);
        throw std::runtime_error{"simulated transit gather failure"};
      }
      succeeded.fetch_add(msgs.size(), std::memory_order_release);
      co_return;
    }
  };

  struct SlowEndpointTransitHop final : llarp::path::TransitHop
  {
    explicit SlowEndpointTransitHop(llarp::runtime::Actor& actor) : TransitHop{actor}
    {}

    CoroutineGate gate{};
    std::atomic<bool> firstChunk{true};
    std::atomic<size_t> activeCount{0};
    std::atomic<size_t> maxConcurrent{0};
    std::atomic<size_t> completedCount{0};
    size_t nextSeq{0};
    std::vector<size_t> completedOrder;

   protected:
    llarp::runtime::Task<void>
    HandleAllUpstream(std::vector<llarp::RelayUpstreamMessage> msgs, llarp::AbstractRouter*) override
    {
      const size_t active = activeCount.fetch_add(1, std::memory_order_acq_rel) + 1;
      size_t prevMax = maxConcurrent.load(std::memory_order_relaxed);
      while (active > prevMax
             and not maxConcurrent.compare_exchange_weak(
                 prevMax, active, std::memory_order_relaxed))
      {}

      std::vector<size_t> seqs;
      seqs.reserve(msgs.size());
      for (size_t i = 0; i < msgs.size(); ++i)
        seqs.push_back(nextSeq++);

      if (firstChunk.exchange(false, std::memory_order_acq_rel))
        co_await gate.wait();

      for (const size_t seq : seqs)
        completedOrder.push_back(seq);

      activeCount.fetch_sub(1, std::memory_order_release);
      completedCount.fetch_add(msgs.size(), std::memory_order_release);
    }
  };

  struct ParsingTestRouter final : public llarp::Router
  {
    std::shared_ptr<llarp::test::FakeEventLoop> fakeLoop;
    std::atomic<size_t> pumpCount{0};
    std::function<llarp::runtime::Task<bool>(
        std::span<const byte_t>, llarp::routing::IMessageHandler*, const llarp::PathID_t&, byte_t)>
        onParse;

    explicit ParsingTestRouter(
        std::shared_ptr<llarp::test::FakeEventLoop> loopPtr =
            std::make_shared<llarp::test::FakeEventLoop>())
        : llarp::Router{loopPtr, nullptr}, fakeLoop{std::move(loopPtr)}
    {
      auto* crypto = llarp::CryptoManager::instance();
      crypto->identity_keygen(_identity);
      crypto->encryption_keygen(_encryption);
      _rc.pubkey = llarp::seckey_topublic(_identity);
      _rc.enckey = llarp::seckey_topublic(_encryption);
      m_LogicActor.start("test-parse-logic");
    }

    ~ParsingTestRouter() override
    {
      m_LogicActor.stop();
    }

    llarp_time_t
    Now() const override
    {
      return fakeLoop->time_now();
    }

    void
    TriggerPump() override
    {
      pumpCount.fetch_add(1, std::memory_order_release);
    }

    llarp::runtime::Task<bool>
    ParseRoutingMessageBuffer(
        std::span<const byte_t> buf,
        llarp::routing::IMessageHandler* h,
        const llarp::PathID_t& rxid,
        byte_t tunnel_flags) override
    {
      if (onParse)
        return onParse(buf, h, rxid, tunnel_flags);
      return llarp::runtime::make_ready_task(true);
    }
  };

  llarp::RelayDownstreamMessage
  MakeTaggedDownstream(uint32_t seq)
  {
    llarp::RelayDownstreamMessage msg{};
    std::array<byte_t, sizeof(uint32_t)> raw{};
    std::memcpy(raw.data(), &seq, sizeof(seq));
    msg.X = std::span<const byte_t>{raw};
    return msg;
  }

  uint32_t
  ReadTaggedSeq(std::span<const byte_t> buf)
  {
    uint32_t seq = 0;
    if (buf.size() < sizeof(seq))
      throw std::runtime_error{"tagged downstream buffer too short"};
    std::memcpy(&seq, buf.data(), sizeof(seq));
    return seq;
  }
}  // namespace

TEST_CASE("TransitWorker GatherLoop recovers after exception in HandleAllUpstream", "[path]")
{
  llarp::sodium::CryptoLibSodium crypto{};
  llarp::CryptoManager cryptoManager{&crypto};

  llarp::runtime::Actor actor;
  actor.start("test-transit-gather-exc");

  {
    llarp::path::PathContext ctx{nullptr};
    llarp::path::TransitWorker worker{ctx, actor};
    worker.Start(1, 1);

    auto throwingHop = std::make_shared<ThrowingTransitHop>(actor);
    throwingHop->pathKey.Fill(0x21);
    throwingHop->nonceXOR.fill(0x31);
    throwingHop->info.txID.Fill(0x41);
    throwingHop->info.rxID.Fill(0x51);

    auto healthyHop = std::make_shared<RecordingTransitHop>(actor);
    healthyHop->pathKey.Fill(0x22);
    healthyHop->nonceXOR.fill(0x32);
    healthyHop->info.txID.Fill(0x42);
    healthyHop->info.rxID.Fill(0x52);

    const std::vector<byte_t> payload(32, byte_t{0xAA});
    llarp::TunnelNonce n1{};
    n1.fill(0x01);
    llarp::TunnelNonce n2{};
    n2.fill(0x02);
    llarp::TunnelNonce n3{};
    n3.fill(0x03);

    worker.SubmitUpstream(throwingHop, {payload, n1});
    REQUIRE(WaitForFlag(throwingHop->threw));

    worker.SubmitUpstream(healthyHop, {payload, n2});
    worker.SubmitUpstream(throwingHop, {payload, n3});
    REQUIRE(WaitForCount(healthyHop->upstream_count, 1));
    REQUIRE(WaitForCount(throwingHop->succeeded, 1));
  }

  actor.stop();
}

TEST_CASE_METHOD(
    llarp::test::LlarpTest<>,
    "PathWorker WakeupLoop recovers after exception in Wakeup",
    "[path]")
{
  llarp::test::TestRouter router;
  llarp::runtime::Actor actor;
  actor.start("test-path-wakeup-exc");

  {
    llarp::path::PathContext ctx{&router};
    llarp::path::PathWorker worker{ctx, actor};
    worker.Start(1, 1);

    const std::vector<RC_t> hops{MakeHop('a'), MakeHop('b')};
    auto path = std::make_shared<Path_t>(
        hops, std::weak_ptr<llarp::path::PathSet>{}, llarp::path::ePathRoleIntro, "wakeup", actor);

    std::atomic<size_t> queueCalls{0};
    std::atomic<bool> threw{false};
    std::atomic<size_t> succeeded{0};
    router.onQueue = [&](const llarp::RouterID&, const llarp::ILinkMessage&) {
      if (queueCalls.fetch_add(1, std::memory_order_acq_rel) == 0)
      {
        threw.store(true, std::memory_order_release);
        throw std::runtime_error{"simulated path wakeup failure"};
      }
      succeeded.fetch_add(1, std::memory_order_release);
      return true;
    };

    const std::vector<byte_t> payload(32, byte_t{0xBB});
    llarp::TunnelNonce n1{};
    n1.fill(0x11);
    llarp::TunnelNonce n2{};
    n2.fill(0x12);

    worker.SubmitUpstream(path, {payload, n1});
    REQUIRE(WaitForFlag(threw));

    worker.SubmitUpstream(path, {payload, n2});
    REQUIRE(WaitForCount(succeeded, 1));
  }

  actor.stop();
}

TEST_CASE_METHOD(
    llarp::test::LlarpTest<>,
    "Path DrainDownstreamChunks isolates throwing payloads and preserves activity and pump",
    "[path]")
{
  ParsingTestRouter router;
  llarp::runtime::Actor actor;
  actor.start("test-path-drain-exc");

  const std::vector<RC_t> hops{MakeHop('a'), MakeHop('b')};
  auto path = std::make_shared<Path_t>(
      hops, std::weak_ptr<llarp::path::PathSet>{}, llarp::path::ePathRoleIntro, "drain", actor);

  std::vector<uint32_t> seen;
  std::atomic<size_t> seenCount{0};
  router.fakeLoop->nowMs.store(12345);
  router.onParse = [&](std::span<const byte_t> buf,
                       llarp::routing::IMessageHandler*,
                       const llarp::PathID_t&,
                       byte_t) -> llarp::runtime::Task<bool> {
    const uint32_t seq = ReadTaggedSeq(buf);
    seen.push_back(seq);
    seenCount.fetch_add(1, std::memory_order_release);
    if (seq == 0)
      throw std::runtime_error{"bad downstream payload"};
    co_return true;
  };

  llarp::test::run_fn(actor, [&] {
    path->EnqueueDownstreamChunk({MakeTaggedDownstream(0), MakeTaggedDownstream(1)}, &router);
    path->EnqueueDownstreamChunk({MakeTaggedDownstream(2)}, &router);
  });

  REQUIRE(WaitForCount(seenCount, 3));
  llarp::test::wait_idle(actor);
  REQUIRE(seen == std::vector<uint32_t>{0, 1, 2});
  REQUIRE(path->LastRemoteActivityAt() == llarp_time_t{12345});
  REQUIRE(router.pumpCount.load(std::memory_order_acquire) == 2);

  actor.stop();
}

TEST_CASE(
    "TransitWorker replay filters are isolated per TransitHop on the same shard",
    "[path][bloom-filter]")
{
  llarp::sodium::CryptoLibSodium crypto{};
  llarp::CryptoManager cryptoManager{&crypto};

  llarp::runtime::Actor actor;
  actor.start("test-transit-isolation");

  {
    llarp::path::PathContext ctx{nullptr};
    llarp::path::TransitWorker worker{ctx, actor};
    worker.Start(1, 1);

    auto hopQuiet = std::make_shared<RecordingTransitHop>(actor);
    hopQuiet->pathKey.Fill(0x11);
    hopQuiet->nonceXOR.fill(0xAA);
    hopQuiet->info.txID.Fill(0x01);
    hopQuiet->info.rxID.Fill(0x02);

    auto hopNoisy = std::make_shared<RecordingTransitHop>(actor);
    hopNoisy->pathKey.Fill(0x22);
    hopNoisy->nonceXOR.fill(0xBB);
    hopNoisy->info.txID.Fill(0x03);
    hopNoisy->info.rxID.Fill(0x04);

    const std::vector<byte_t> payload(32, byte_t{0x55});
    llarp::TunnelNonce quietNonce{};
    quietNonce.fill(0x77);
    llarp::TunnelNonce sentinelNonce{};
    sentinelNonce.fill(0x88);

    worker.SubmitUpstream(hopQuiet, {payload, quietNonce});
    worker.SubmitDownstream(hopQuiet, {payload, quietNonce});
    REQUIRE(WaitForCount(hopQuiet->upstream_count, 1));
    REQUIRE(WaitForCount(hopQuiet->downstream_count, 1));

    const size_t floodTotal = 3 * llarp::path::TransitHop::ReplayFilterMaxItems;
    constexpr size_t batchSize = 500;
    size_t sent = 0;
    while (sent < floodTotal)
    {
      const size_t end = std::min(floodTotal, sent + batchSize);
      for (size_t i = sent; i < end; ++i)
      {
        llarp::TunnelNonce n{};
        std::memcpy(n.data(), &i, sizeof(i));
        worker.SubmitUpstream(hopNoisy, {payload, n});
        worker.SubmitDownstream(hopNoisy, {payload, n});
      }
      sent = end;
      REQUIRE(WaitForCount(hopNoisy->upstream_count, sent));
      REQUIRE(WaitForCount(hopNoisy->downstream_count, sent));
    }

    worker.SubmitUpstream(hopQuiet, {payload, quietNonce});
    worker.SubmitUpstream(hopQuiet, {payload, sentinelNonce});
    REQUIRE(WaitForCount(hopQuiet->upstream_count, 2));
    CHECK(hopQuiet->upstream_count.load() == 2);
    CHECK(hopQuiet->upstream_nonces.size() == 2);
    CHECK(hopQuiet->upstream_nonces[0] != hopQuiet->upstream_nonces[1]);

    worker.SubmitDownstream(hopQuiet, {payload, quietNonce});
    worker.SubmitDownstream(hopQuiet, {payload, sentinelNonce});
    REQUIRE(WaitForCount(hopQuiet->downstream_count, 2));
    CHECK(hopQuiet->downstream_count.load() == 2);
    CHECK(hopQuiet->downstream_nonces.size() == 2);
    CHECK(hopQuiet->downstream_nonces[0] != hopQuiet->downstream_nonces[1]);
  }

  actor.stop();
}

TEST_CASE_METHOD(
    llarp::test::LlarpTest<>,
    "TransitWorker dispatches endpoint upstream batches asynchronously without HOL blocking",
    "[path]")
{
  ParsingTestRouter router;
  llarp::runtime::Actor actor;
  actor.start("test-transit-endpoint-hol");

  {
    llarp::path::PathContext ctx{&router};
    llarp::path::TransitWorker worker{ctx, actor};
    worker.Start(1, 1);

    auto endpointHop = std::make_shared<SlowEndpointTransitHop>(actor);
    endpointHop->pathKey.Fill(0x31);
    endpointHop->nonceXOR.fill(0xA1);
    endpointHop->info.txID.Fill(0x11);
    endpointHop->info.rxID.Fill(0x12);
    endpointHop->info.upstream = router.PublicKey();
    REQUIRE(endpointHop->IsEndpoint(router.PublicKey()));

    auto relayHop = std::make_shared<RecordingTransitHop>(actor);
    relayHop->pathKey.Fill(0x32);
    relayHop->nonceXOR.fill(0xA2);
    relayHop->info.txID.Fill(0x21);
    relayHop->info.rxID.Fill(0x22);
    relayHop->info.upstream.Fill(0xFE);
    REQUIRE_FALSE(relayHop->IsEndpoint(router.PublicKey()));

    const std::vector<byte_t> payload(32, byte_t{0x66});
    auto makeNonce = [](byte_t tag) {
      llarp::TunnelNonce n{};
      n.fill(tag);
      return n;
    };

    worker.SubmitUpstream(endpointHop, {payload, makeNonce(byte_t{0x01})});
    worker.SubmitUpstream(relayHop, {payload, makeNonce(byte_t{0x02})});

    REQUIRE(WaitForFlag(endpointHop->gate.waiting));
    REQUIRE(WaitForCount(relayHop->upstream_count, 1));
    CHECK(endpointHop->completedCount.load(std::memory_order_acquire) == 0);

    worker.SubmitUpstream(endpointHop, {payload, makeNonce(byte_t{0x03})});
    worker.SubmitUpstream(endpointHop, {payload, makeNonce(byte_t{0x04})});
    worker.SubmitUpstream(relayHop, {payload, makeNonce(byte_t{0x05})});
    REQUIRE(WaitForCount(relayHop->upstream_count, 2));
    CHECK(endpointHop->completedCount.load(std::memory_order_acquire) == 0);

    llarp::test::run_fn(actor, [&] { endpointHop->gate.release(); });
    REQUIRE(WaitForCount(endpointHop->completedCount, 3));
    CHECK(endpointHop->maxConcurrent.load(std::memory_order_acquire) == 1);
    CHECK(endpointHop->completedOrder == std::vector<size_t>{0, 1, 2});
  }

  actor.stop();
}

TEST_CASE_METHOD(
    llarp::test::LlarpTest<>,
    "Path EnqueueDownstreamChunk bounds pending queue and drops oldest chunks",
    "[path]")
{
  ParsingTestRouter router;
  llarp::runtime::Actor actor;
  actor.start("test-path-down-cap");

  const std::vector<RC_t> hops{MakeHop('a'), MakeHop('b')};
  auto path = std::make_shared<Path_t>(
      hops, std::weak_ptr<llarp::path::PathSet>{}, llarp::path::ePathRoleIntro, "cap", actor);

  CoroutineGate gate{};
  std::vector<uint32_t> seen;
  std::atomic<size_t> seenCount{0};
  router.onParse = [&](std::span<const byte_t> buf,
                       llarp::routing::IMessageHandler*,
                       const llarp::PathID_t&,
                       byte_t) -> llarp::runtime::Task<bool> {
    const uint32_t seq = ReadTaggedSeq(buf);
    if (seq == 0)
      co_await gate.wait();
    seen.push_back(seq);
    seenCount.fetch_add(1, std::memory_order_release);
    co_return true;
  };

  constexpr uint32_t overflow = 10;
  constexpr uint32_t maxQueued = static_cast<uint32_t>(Path_t::MaxPendingDownstreamChunks);

  bool wasWaiting = false;
  llarp::test::run_fn(actor, [&] {
    path->EnqueueDownstreamChunk({MakeTaggedDownstream(0)}, &router);
    wasWaiting = gate.waiting.load(std::memory_order_acquire);
    for (uint32_t seq = 1; seq <= maxQueued + overflow; ++seq)
      path->EnqueueDownstreamChunk({MakeTaggedDownstream(seq)}, &router);
    gate.release();
  });
  REQUIRE(wasWaiting);

  REQUIRE(WaitForCount(seenCount, 1 + maxQueued));
  llarp::test::wait_idle(actor);
  REQUIRE(seen.size() == 1 + maxQueued);
  REQUIRE(seen.front() == 0);
  REQUIRE(seen[1] == overflow + 1);
  REQUIRE(seen.back() == maxQueued + overflow);

  actor.stop();
}

namespace
{
  struct CapturingOMH final : public llarp::IOutboundMessageHandler
  {
    std::mutex mutex;
    std::vector<std::pair<llarp::RouterID, llarp::PreEncodedMessage>> preEncoded;
    std::vector<std::pair<llarp::RouterID, std::vector<byte_t>>> fallbackEncoded;
    std::atomic<size_t> total{0};

    llarp::runtime::Task<llarp::SendStatus>
    QueueMessage(const llarp::RouterID&, const llarp::ILinkMessage&) override
    {
      co_return llarp::SendStatus::Success;
    }

    llarp::runtime::Task<bool>
    QueueMessageNoWait(const llarp::RouterID& remote, const llarp::ILinkMessage& msg) override
    {
      const llarp::ILinkMessage* ptr = &msg;
      return QueueMessagesNoWait(remote, std::span<const llarp::ILinkMessage* const>{&ptr, 1});
    }

    llarp::runtime::Task<bool>
    QueueMessagesNoWait(
        const llarp::RouterID& remote,
        std::span<const llarp::ILinkMessage* const> msgs) override
    {
      std::array<byte_t, MAX_LINK_MSG_SIZE> scratch{};
      std::scoped_lock lock{mutex};
      for (const auto* msg : msgs)
      {
        auto storage = std::span<byte_t>{scratch};
        auto buf = storage;
        llarp::serialize::Encode(buf, *msg);
        const auto written = llarp::span_consumed(storage, buf);
        fallbackEncoded.emplace_back(
            remote, std::vector<byte_t>(written.begin(), written.end()));
      }
      total.fetch_add(msgs.size(), std::memory_order_release);
      return llarp::runtime::make_ready_task(true);
    }

    llarp::runtime::Task<bool>
    QueuePreEncodedMessagesNoWait(
        const llarp::RouterID& remote, std::vector<llarp::PreEncodedMessage> msgs) override
    {
      const size_t n = msgs.size();
      {
        std::scoped_lock lock{mutex};
        for (auto& msg : msgs)
          preEncoded.emplace_back(remote, std::move(msg));
      }
      total.fetch_add(n, std::memory_order_release);
      return llarp::runtime::make_ready_task(true);
    }

    llarp::runtime::Task<void>
    Pump() override
    {
      return llarp::runtime::make_ready_task();
    }

    llarp::runtime::Task<void>
    RemovePath(llarp::PathID_t) override
    {
      return llarp::runtime::make_ready_task();
    }
  };

  struct DummyReadySession final : public llarp::ILinkSession
  {
    llarp::PubKey pk{};
    llarp::SockAddr addr{};
    llarp::RouterContact rc{};

    explicit DummyReadySession(const llarp::RouterID& key) : pk{key.data()}
    {
      rc.pubkey = pk;
    }

    llarp::runtime::Task<void>
    Pump() override
    {
      co_return;
    }
    llarp::runtime::Task<void>
    Tick(llarp_time_t) override
    {
      co_return;
    }
    llarp::runtime::Task<DeliveryStatus>
    SendMessageBuffer(Message_t, uint16_t) override
    {
      co_return DeliveryStatus::eDeliverySuccess;
    }
    llarp::runtime::Task<void>
    Start() override
    {
      co_return;
    }
    llarp::runtime::Task<void>
    Close() override
    {
      co_return;
    }
    llarp::runtime::Task<bool>
    SendKeepAlive() override
    {
      co_return true;
    }
    bool
    IsEstablished() const override
    {
      return true;
    }
    bool
    IsReady() const override
    {
      return true;
    }
    bool
    TimedOut(llarp_time_t) const override
    {
      return false;
    }
    llarp::PubKey
    GetPubKey() const override
    {
      return pk;
    }
    bool
    IsInbound() const override
    {
      return true;
    }
    const llarp::SockAddr&
    GetRemoteEndpoint() const override
    {
      return addr;
    }
    llarp::RouterContact
    GetRemoteRC() const override
    {
      return rc;
    }
    size_t
    SendQueueBacklog() const override
    {
      return 0;
    }
    llarp::ILinkLayer*
    GetLinkLayer() const override
    {
      return nullptr;
    }
    llarp::runtime::Task<bool>
    RenegotiateSession() override
    {
      co_return true;
    }
    bool
    ShouldPing() const override
    {
      return false;
    }
    llarp::SessionStats
    GetSessionStats() const override
    {
      return {};
    }
    llarp::runtime::Task<void>
    HandlePlaintext() override
    {
      co_return;
    }
  };

  struct TransitForwardTestRouter final : public llarp::Router
  {
    CapturingOMH captureOmh;

    TransitForwardTestRouter()
        : llarp::Router{std::make_shared<llarp::test::FakeEventLoop>(), nullptr}
    {
      auto* crypto = llarp::CryptoManager::instance();
      crypto->identity_keygen(_identity);
      crypto->encryption_keygen(_encryption);
      _rc.pubkey = llarp::seckey_topublic(_identity);
      _rc.enckey = llarp::seckey_topublic(_encryption);
      m_LogicActor.start("test-fwd-logic");
      m_TransitWorker.Start(1, 1);
    }

    ~TransitForwardTestRouter() override
    {
      m_LogicActor.stop();
    }

    llarp::IOutboundMessageHandler&
    outboundMessageHandler() override
    {
      return captureOmh;
    }

    llarp::runtime::Task<bool>
    QueueManyToOrQueue(
        const llarp::RouterID& remote,
        std::span<const llarp::ILinkMessage* const> msgs) override
    {
      return captureOmh.QueueMessagesNoWait(remote, msgs);
    }
  };
}  // namespace

TEST_CASE_METHOD(
    llarp::test::LlarpTest<>,
    "Intermediate transit hops forward canonical frames in-place and fall back on non-canonical",
    "[path][transit]")
{
  TransitForwardTestRouter router;
  auto& logic = router.logicActor();

  llarp::RouterID downstreamPeer{};
  llarp::RouterID upstreamPeer{};
  downstreamPeer.Fill(0x11);
  upstreamPeer.Fill(0x22);

  auto hop = std::make_shared<llarp::path::TransitHop>(logic);
  hop->info.downstream = downstreamPeer;
  hop->info.upstream = upstreamPeer;
  hop->info.rxID.Fill(0x33);
  hop->info.txID.Fill(0x44);
  hop->pathKey.Fill(0x55);
  hop->nonceXOR.fill(0x66);

  DummyReadySession downSess{downstreamPeer};
  DummyReadySession upSess{upstreamPeer};

  const std::vector<byte_t> plaintext(128, byte_t{0xAB});

  // 1. Canonical v1 upstream with CE set and dirty reserved bits -> mutated in-place
  llarp::TunnelNonce upNonce{};
  upNonce.fill(0x10);
  upNonce[llarp::TUNNEL_NONCE_FLAGS_INDEX] = byte_t{0xFFU};  // CE=1 + dirty reserved bits
  std::vector<byte_t> upWire;
  {
    llarp::RelayUpstreamMessage inMsg{};
    inMsg.version = llarp::RELAY_VERSION_ECN;
    inMsg.pathid = hop->info.rxID;
    inMsg.Y = upNonce;
    inMsg.X = plaintext;
    std::array<byte_t, 512> buf{};
    auto storage = std::span<byte_t>{buf};
    auto cur = storage;
    llarp::serialize::Encode(cur, inMsg);
    auto written = llarp::span_consumed(storage, cur);
    upWire.assign(written.begin(), written.end());
  }

  // 2. Canonical v0 downstream -> mutated in-place
  llarp::TunnelNonce downNonce{};
  downNonce.fill(0x20);
  std::vector<byte_t> downWire;
  {
    llarp::RelayDownstreamMessage inMsg{};
    inMsg.version = llarp::RELAY_VERSION_LEGACY;
    inMsg.pathid = hop->info.txID;
    inMsg.Y = downNonce;
    inMsg.X = plaintext;
    std::array<byte_t, 512> buf{};
    auto storage = std::span<byte_t>{buf};
    auto cur = storage;
    llarp::serialize::Encode(cur, inMsg);
    auto written = llarp::span_consumed(storage, cur);
    downWire.assign(written.begin(), written.end());
  }

  // 3. Non-canonical legacy upstream omitting "v" -> falls back to re-encoding
  llarp::TunnelNonce legacyNonce{};
  legacyNonce.fill(0x30);
  std::vector<byte_t> legacyWire;
  {
    llarp::bt_dict_producer dict{};
    dict.append("a", "u");
    dict.append("p", std::span<const byte_t>{hop->info.rxID});
    dict.append("x", std::span<const byte_t>{plaintext});
    dict.append("y", std::span<const byte_t>{legacyNonce});
    auto v = dict.view();
    legacyWire.assign(
        reinterpret_cast<const byte_t*>(v.data()),
        reinterpret_cast<const byte_t*>(v.data()) + v.size());
  }

  llarp::test::run_fn(logic, [&] {
    router.pathContext().PutTransitHop(hop);
    REQUIRE(router.inbound_link_msg_parser.ProcessFrom(&downSess, std::move(upWire)).await_ready());
    REQUIRE(router.inbound_link_msg_parser.ProcessFrom(&upSess, std::move(downWire)).await_ready());
    REQUIRE(
        router.inbound_link_msg_parser.ProcessFrom(&downSess, std::move(legacyWire)).await_ready());
  });

  REQUIRE(WaitForCount(router.captureOmh.total, 3));

  std::scoped_lock lock{router.captureOmh.mutex};
  REQUIRE(router.captureOmh.preEncoded.size() == 2);
  REQUIRE(router.captureOmh.fallbackEncoded.size() == 1);

  // Verify upstream pre-encoded frame
  bool sawUp = false;
  bool sawDown = false;
  for (const auto& [dst, pre] : router.captureOmh.preEncoded)
  {
    if (dst == upstreamPeer)
    {
      sawUp = true;
      CHECK(pre.pathid == hop->info.txID);
      REQUIRE(pre.tunnelFlagsOffset == pre.message.size() - 2);
      CHECK(pre.message[pre.tunnelFlagsOffset] == llarp::TUNNEL_NONCE_CE);

      llarp::RelayUpstreamMessage dec{};
      auto sp = std::span<const byte_t>{pre.message};
      llarp::serialize::Decode(sp, dec);
      CHECK(dec.pathid == hop->info.txID);
      CHECK(dec.version == llarp::RELAY_VERSION_ECN);
      CHECK(dec.Y == llarp::XorTunnelNonce(upNonce, hop->nonceXOR, llarp::RELAY_VERSION_ECN));
      auto expectedX = plaintext;
      llarp::CryptoManager::instance()->xchacha20(expectedX, hop->pathKey, upNonce);
      CHECK(std::ranges::equal(std::span<const byte_t>{dec.X}, expectedX));
    }
    else if (dst == downstreamPeer)
    {
      sawDown = true;
      CHECK(pre.pathid == hop->info.rxID);
      CHECK(pre.tunnelFlagsOffset == 0);

      llarp::RelayDownstreamMessage dec{};
      auto sp = std::span<const byte_t>{pre.message};
      llarp::serialize::Decode(sp, dec);
      CHECK(dec.pathid == hop->info.rxID);
      CHECK(dec.version == llarp::RELAY_VERSION_LEGACY);
      CHECK(dec.Y == llarp::XorTunnelNonce(downNonce, hop->nonceXOR, llarp::RELAY_VERSION_LEGACY));
      auto expectedX = plaintext;
      llarp::CryptoManager::instance()->xchacha20(expectedX, hop->pathKey, downNonce);
      CHECK(std::ranges::equal(std::span<const byte_t>{dec.X}, expectedX));
    }
  }
  CHECK(sawUp);
  CHECK(sawDown);

  // Verify legacy omitted-"v" fallback produced canonical v0 output
  const auto& [fbDst, fbBytes] = router.captureOmh.fallbackEncoded[0];
  CHECK(fbDst == upstreamPeer);
  llarp::RelayUpstreamMessage fbDec{};
  auto fbSpan = std::span<const byte_t>{fbBytes};
  llarp::serialize::Decode(fbSpan, fbDec);
  CHECK(fbDec.pathid == hop->info.txID);
  CHECK(fbDec.version == llarp::RELAY_VERSION_LEGACY);
  CHECK(fbDec.Y == llarp::XorTunnelNonce(legacyNonce, hop->nonceXOR, llarp::RELAY_VERSION_LEGACY));
  auto expectedLegacyX = plaintext;
  llarp::CryptoManager::instance()->xchacha20(expectedLegacyX, hop->pathKey, legacyNonce);
  CHECK(std::ranges::equal(std::span<const byte_t>{fbDec.X}, expectedLegacyX));
}
