#include <llarp/crypto/crypto_libsodium.hpp>
#include <llarp/path/path.hpp>
#include <llarp/path/path_context.hpp>
#include <llarp/path/transit_hop.hpp>
#include <llarp/runtime/actor.hpp>
#include <llarp/serialize.hpp>
#include <catch2/catch.hpp>

#include <atomic>
#include <chrono>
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
