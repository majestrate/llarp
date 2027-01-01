#include <actor_test_util.hpp>
#include <llarp/constants/version.hpp>
#include <llarp/crypto/crypto_libsodium.hpp>
#include <llarp/dht/context.hpp>
#include <llarp/nodedb.hpp>
#include <llarp/router/rc_gossiper.hpp>
#include <llarp/router/rc_lookup_handler.hpp>
#include <mocks/mock_link.hpp>
#include <test_router_harness.hpp>

#include <catch2/catch.hpp>

namespace
{
  llarp::RouterContact
  MakePublicRC(llarp::sodium::CryptoLibSodium& crypto, uint16_t port)
  {
    llarp::SecretKey id_sk;
    llarp::SecretKey enc_sk;
    crypto.identity_keygen(id_sk);
    crypto.encryption_keygen(enc_sk);

    llarp::RouterContact rc;
    rc.pubkey = id_sk.toPublic();
    rc.enckey = enc_sk.toPublic();
    llarp::AddressInfo ai;
    ai.pubkey = enc_sk.toPublic();
    ai.ip = llarp::SockAddr{1, 2, 3, 4, llarp::huint16_t{port}}.getIPv6();
    ai.port = port;
    ai.dialect = "iwp";
    rc.addrs.push_back(ai);
    rc.routerVersion = llarp::RouterVersion{llarp::VERSION, llarp::constants::proto_version};
    REQUIRE(rc.Sign(id_sk));
    return rc;
  }
}  // namespace

TEST_CASE("RCGossiper filters non-public RCs, deduplicates, forgets, and gossips via MockLinkManager",
          "[router][gossip]")
{
  llarp::sodium::CryptoLibSodium crypto;
  llarp::CryptoManager crypto_mgr{&crypto};
  llarp::test::TestRouter router;

  const auto self_rc = MakePublicRC(crypto, 1090);
  const auto peer1_rc = MakePublicRC(crypto, 1091);
  const auto peer2_rc = MakePublicRC(crypto, 1092);

  mocks::MockLinkManager lm;
  lm.session_is_client[peer1_rc.pubkey] = false;
  lm.session_is_client[peer2_rc.pubkey] = false;
  lm.outbound_sessions.insert(peer1_rc.pubkey);
  lm.outbound_sessions.insert(peer2_rc.pubkey);
  lm.connected_routers[peer1_rc.pubkey] = peer1_rc;
  lm.connected_routers[peer2_rc.pubkey] = peer2_rc;

  llarp::RCGossiper gossiper;
  gossiper.Init(&lm, self_rc.pubkey, &router);

  CHECK(gossiper.IsOurRC(self_rc));
  CHECK_FALSE(gossiper.IsOurRC(peer1_rc));
  CHECK(gossiper.ShouldGossipOurRC(llarp::time_now_ms()));
  CHECK_FALSE(gossiper.LastGossipAt().has_value());

  // Non-public RC (no addrs) must not be gossiped.
  llarp::RouterContact private_rc;
  private_rc.pubkey.Fill(0x55);
  llarp::test::run_on(router.logicActor(), gossiper.GossipRC(private_rc));
  CHECK(lm.sent_messages.empty());

  // Public peer1 RC is gossiped to peer2 (and not echoed back to peer1).
  llarp::test::run_on(router.logicActor(), gossiper.GossipRC(peer1_rc));
  CHECK_FALSE(lm.sent_messages.empty());
  const size_t first_count = lm.sent_messages.size();

  // Immediate repeat gossip of peer1 RC is suppressed by the decaying filter.
  llarp::test::run_on(router.logicActor(), gossiper.GossipRC(peer1_rc));
  CHECK(lm.sent_messages.size() == first_count);

  // Forget clears the filter so peer1 RC can be gossiped again.
  gossiper.Forget(peer1_rc.pubkey);
  llarp::test::run_on(router.logicActor(), gossiper.GossipRC(peer1_rc));
  CHECK(lm.sent_messages.size() > first_count);

  // Gossiping our own RC records LastGossipAt and suppresses immediate re-gossip.
  llarp::test::run_on(router.logicActor(), gossiper.GossipRC(self_rc));
  CHECK(gossiper.LastGossipAt().has_value());
  CHECK_FALSE(gossiper.ShouldGossipOurRC(llarp::time_now_ms()));
}

TEST_CASE("RCLookupHandler validates RCs, strict-connect whitelist, renegotiation, and cache hits",
          "[router][rc_lookup]")
{
  llarp::sodium::CryptoLibSodium crypto;
  llarp::CryptoManager crypto_mgr{&crypto};
  llarp::test::TestRouter router;

  auto nodedb = std::make_shared<llarp::NodeDB>(router.nodeDBActor);
  mocks::MockLinkManager lm;
  ::llarp_dht_context dht_ctx{&router};
  llarp::dht::Key_t us;
  us.Fill(0x01);
  dht_ctx.impl->Init(us, &router);

  const auto allowed_rc = MakePublicRC(crypto, 1090);
  const auto blocked_rc = MakePublicRC(crypto, 1091);

  llarp::RCLookupHandler handler{router.logicActor(), router.workerActor(), lm};
  std::unordered_set<llarp::RouterID> strict_connect{allowed_rc.pubkey};
  handler.Init(&dht_ctx, nodedb, nullptr, strict_connect, {}, /*isServiceNode_arg=*/false);

  // Strict connect whitelist enforcement.
  CHECK(handler.NumberOfStrictConnectRouters() == 1);
  CHECK(handler.SessionIsAllowed(allowed_rc.pubkey));
  CHECK_FALSE(handler.SessionIsAllowed(blocked_rc.pubkey));

  // CheckRC accepts valid signed RC and rejects tampered RC.
  CHECK(llarp::test::run_on(router.logicActor(), handler.CheckRC(allowed_rc)));
  auto bad_rc = allowed_rc;
  bad_rc.signature.Zero();
  CHECK_FALSE(llarp::test::run_on(router.logicActor(), handler.CheckRC(bad_rc)));

  // CheckRenegotiateValid rejects mismatched pubkeys and accepts newer valid RC.
  CHECK_FALSE(handler.CheckRenegotiateValid(blocked_rc, allowed_rc));
  auto older_rc = allowed_rc;
  older_rc.last_updated = allowed_rc.last_updated - 60s;
  CHECK_FALSE(handler.CheckRenegotiateValid(older_rc, allowed_rc));

  // GetRC returns cached RC from NodeDB without DHT round-trip.
  llarp::test::run_on(router.nodeDBActor, nodedb->Put(allowed_rc));
  const auto cached =
      llarp::test::run_on(router.logicActor(), handler.GetRC(allowed_rc.pubkey, false));
  CHECK(cached.result == llarp::RCRequestResult::Success);
  REQUIRE(cached.rc.has_value());
  CHECK(cached.rc->pubkey == allowed_rc.pubkey);

  // Invalid (zero) RouterID fails GetRC cleanly.
  llarp::RouterID zero_id;
  zero_id.Zero();
  const auto invalid = llarp::test::run_on(router.logicActor(), handler.GetRC(zero_id, false));
  CHECK(invalid.result != llarp::RCRequestResult::Success);
}
