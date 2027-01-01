#include <llarp/crypto/crypto_libsodium.hpp>
#include <llarp/dht/context.hpp>
#include <llarp/dht/message.hpp>
#include <llarp/serialize.hpp>
#include <llarp/service/identity.hpp>
#include <test_router_harness.hpp>
#include <test/actor_test_util.hpp>

#include <catch2/catch.hpp>

namespace
{
  template <typename MsgT>
  std::vector<byte_t>
  EncodeDHT(const MsgT& msg)
  {
    std::array<byte_t, 8192> tmp{};
    std::span<byte_t> out{tmp};
    llarp::serialize::BEncode::encode_buffer(out, msg);
    const size_t written = tmp.size() - out.size();
    return std::vector<byte_t>{tmp.data(), tmp.data() + written};
  }
}  // namespace

TEST_CASE("DHT DecodeMesssage round-trips all DHT message variants", "[dht]")
{
  llarp::sodium::CryptoLibSodium crypto;
  llarp::CryptoManager crypto_mgr{&crypto};
  llarp::dht::Key_t from;
  from.Fill(0x11);

  SECTION("FindRouterMessage by RouterID and exploratory")
  {
    llarp::RouterID target;
    target.Fill(0x22);
    llarp::dht::FindRouterMessage by_id{42, target};
    const auto raw1 = EncodeDHT(by_id);
    const auto dec1 = llarp::dht::DecodeMesssage(from, raw1, false);
    REQUIRE(dec1.has_value());
    REQUIRE(std::holds_alternative<llarp::dht::FindRouterMessage>(*dec1));
    const auto& m1 = std::get<llarp::dht::FindRouterMessage>(*dec1);
    CHECK(m1.txid == 42);
    CHECK(m1.targetKey == target);
    CHECK_FALSE(m1.exploritory);

    llarp::dht::FindRouterMessage explore{43};
    const auto raw2 = EncodeDHT(explore);
    const auto dec2 = llarp::dht::DecodeMesssage(from, raw2, true);
    REQUIRE(dec2.has_value());
    REQUIRE(std::holds_alternative<llarp::dht::FindRouterMessage>(*dec2));
    const auto& m2 = std::get<llarp::dht::FindRouterMessage>(*dec2);
    CHECK(m2.txid == 43);
    CHECK(m2.exploritory);
    CHECK(m2.relayed);
  }

  SECTION("GotRouterMessage with nearKeys and closerTarget")
  {
    llarp::RouterID r1;
    llarp::RouterID r2;
    r1.Fill(0x31);
    r2.Fill(0x32);
    llarp::dht::GotRouterMessage near_msg{55, std::vector<llarp::RouterID>{r1, r2}, false};
    const auto raw1 = EncodeDHT(near_msg);
    const auto dec1 = llarp::dht::DecodeMesssage(from, raw1, false);
    REQUIRE(dec1.has_value());
    REQUIRE(std::holds_alternative<llarp::dht::GotRouterMessage>(*dec1));
    const auto& m1 = std::get<llarp::dht::GotRouterMessage>(*dec1);
    CHECK(m1.txid == 55);
    REQUIRE(m1.nearKeys.size() == 2);
    CHECK(m1.nearKeys[0] == r1);
    CHECK(m1.nearKeys[1] == r2);

    llarp::dht::Key_t closer;
    closer.Fill(0x33);
    llarp::dht::GotRouterMessage closer_msg{from, closer, 56, true};
    const auto raw2 = EncodeDHT(closer_msg);
    const auto dec2 = llarp::dht::DecodeMesssage(from, raw2, true);
    REQUIRE(dec2.has_value());
    REQUIRE(std::holds_alternative<llarp::dht::GotRouterMessage>(*dec2));
    const auto& m2 = std::get<llarp::dht::GotRouterMessage>(*dec2);
    CHECK(m2.txid == 56);
    REQUIRE(m2.closerTarget != nullptr);
    CHECK(*m2.closerTarget == closer);
  }

  SECTION("FindIntroMessage by location and by tag")
  {
    llarp::dht::Key_t loc;
    loc.Fill(0x41);
    llarp::dht::FindIntroMessage by_loc{60, loc, 2};
    const auto raw1 = EncodeDHT(by_loc);
    const auto dec1 = llarp::dht::DecodeMesssage(from, raw1, false);
    REQUIRE(dec1.has_value());
    REQUIRE(std::holds_alternative<llarp::dht::FindIntroMessage>(*dec1));
    const auto& m1 = std::get<llarp::dht::FindIntroMessage>(*dec1);
    CHECK(m1.txID == 60);
    CHECK(m1.location == loc);
    CHECK(m1.relayOrder == 2);

    llarp::service::Tag tag{"exit"};
    llarp::dht::FindIntroMessage by_tag{tag, 61};
    const auto raw2 = EncodeDHT(by_tag);
    const auto dec2 = llarp::dht::DecodeMesssage(from, raw2, false);
    REQUIRE(dec2.has_value());
    REQUIRE(std::holds_alternative<llarp::dht::FindIntroMessage>(*dec2));
    const auto& m2 = std::get<llarp::dht::FindIntroMessage>(*dec2);
    CHECK(m2.txID == 61);
    CHECK(m2.tagName == tag);
  }

  SECTION("PublishIntroMessage and GotIntroMessage")
  {
    llarp::service::Identity id;
    id.RegenerateKeys();
    const auto now = llarp::time_now_ms();
    llarp::service::IntroSet iset;
    iset.addressKeys = id.pub;
    iset.timestampSignedAt = now;
    llarp::service::Introduction intro;
    intro.router.Fill(0x51);
    intro.pathID.Fill(0x52);
    intro.expiresAt = now + 10min;
    iset.intros.push_back(intro);
    const auto enc = id.EncryptAndSignIntroSet(iset, now);
    REQUIRE(enc.has_value());

    llarp::dht::PublishIntroMessage pub{*enc, 70, true, 1};
    const auto raw_pub = EncodeDHT(pub);
    const auto dec_pub = llarp::dht::DecodeMesssage(from, raw_pub, true);
    REQUIRE(dec_pub.has_value());
    REQUIRE(std::holds_alternative<llarp::dht::PublishIntroMessage>(*dec_pub));
    const auto& mpub = std::get<llarp::dht::PublishIntroMessage>(*dec_pub);
    CHECK(mpub.txID == 70);
    CHECK(mpub.relayOrder == 1);
    CHECK(mpub.introset.Verify(now));

    llarp::dht::GotIntroMessage got{std::vector<llarp::service::EncryptedIntroSet>{*enc}, 71};
    const auto raw_got = EncodeDHT(got);
    const auto dec_got = llarp::dht::DecodeMesssage(from, raw_got, false);
    REQUIRE(dec_got.has_value());
    REQUIRE(std::holds_alternative<llarp::dht::GotIntroMessage>(*dec_got));
    const auto& mgot = std::get<llarp::dht::GotIntroMessage>(*dec_got);
    CHECK(mgot.txid == 71);
    REQUIRE(mgot.found.size() == 1);
    CHECK(mgot.found[0].Verify(now));
  }

  SECTION("FindNameMessage and GotNameMessage")
  {
    llarp::dht::Key_t name_hash;
    name_hash.Fill(0x61);
    llarp::dht::FindNameMessage find_name{from, name_hash, 80};
    const auto raw_fn = EncodeDHT(find_name);
    const auto dec_fn = llarp::dht::DecodeMesssage(from, raw_fn, false);
    REQUIRE(dec_fn.has_value());
    REQUIRE(std::holds_alternative<llarp::dht::FindNameMessage>(*dec_fn));
    const auto& mfn = std::get<llarp::dht::FindNameMessage>(*dec_fn);
    CHECK(mfn.TxID == 80);
    CHECK(mfn.NameHash == name_hash);

    llarp::service::EncryptedName enc_name;
    enc_name.ciphertext = {byte_t{1}, byte_t{2}, byte_t{3}, byte_t{4}};
    enc_name.nonce.fill(0x62);
    llarp::dht::GotNameMessage got_name{from, 81, enc_name};
    const auto raw_gn = EncodeDHT(got_name);
    const auto dec_gn = llarp::dht::DecodeMesssage(from, raw_gn, false);
    REQUIRE(dec_gn.has_value());
    REQUIRE(std::holds_alternative<llarp::dht::GotNameMessage>(*dec_gn));
    const auto& mgn = std::get<llarp::dht::GotNameMessage>(*dec_gn);
    CHECK(mgn.TxID == 81);
    CHECK(mgn.result.ciphertext == enc_name.ciphertext);
    CHECK(mgn.result.nonce == enc_name.nonce);
  }

  SECTION("FindHopStatsMessage and GotHopStatsMessage")
  {
    llarp::SecretKey sk;
    llarp::SecretKey peer_sk;
    crypto.identity_keygen(sk);
    crypto.identity_keygen(peer_sk);
    const llarp::RouterID answerer{sk.toPublic()};
    const llarp::RouterID peer{peer_sk.toPublic()};

    llarp::dht::FindHopStatsMessage fhs{90, answerer, peer};
    const auto raw_fhs = EncodeDHT(fhs);
    const auto dec_fhs = llarp::dht::DecodeMesssage(from, raw_fhs, false);
    REQUIRE(dec_fhs.has_value());
    REQUIRE(std::holds_alternative<llarp::dht::FindHopStatsMessage>(*dec_fhs));
    const auto& mfhs = std::get<llarp::dht::FindHopStatsMessage>(*dec_fhs);
    CHECK(mfhs.txid == 90);
    CHECK(mfhs.targetKey == answerer);
    CHECK(mfhs.peer == peer);

    llarp::HopStatsRecord rec{answerer, peer, 100, 5, 2, llarp::time_now_ms()};
    llarp::dht::GotHopStatsMessage ghs{from, 91, answerer, {rec}};
    REQUIRE(ghs.Sign(sk));
    REQUIRE(ghs.Verify());
    const auto raw_ghs = EncodeDHT(ghs);
    const auto dec_ghs = llarp::dht::DecodeMesssage(from, raw_ghs, false);
    REQUIRE(dec_ghs.has_value());
    REQUIRE(std::holds_alternative<llarp::dht::GotHopStatsMessage>(*dec_ghs));
    const auto& mghs = std::get<llarp::dht::GotHopStatsMessage>(*dec_ghs);
    CHECK(mghs.txid == 91);
    CHECK(mghs.answerer == answerer);
    CHECK(mghs.Verify());
  }
}

TEST_CASE("DHT DecodeMesssage and DecodeMesssageList reject malformed inputs", "[dht]")
{
  llarp::dht::Key_t from;
  from.Fill(0x99);

  auto to_bytes = [](std::string_view s) {
    std::vector<byte_t> out(s.size());
    for (size_t i = 0; i < s.size(); ++i)
      out[i] = static_cast<byte_t>(s[i]);
    return out;
  };

  CHECK_FALSE(llarp::dht::DecodeMesssage(from, to_bytes("")).has_value());
  CHECK_FALSE(llarp::dht::DecodeMesssage(from, to_bytes("de")).has_value());
  CHECK_FALSE(llarp::dht::DecodeMesssage(from, to_bytes("d1:A1:Ze")).has_value());
  CHECK_FALSE(llarp::dht::DecodeMesssage(from, to_bytes("d1:A2:RRe")).has_value());
  CHECK_FALSE(llarp::dht::DecodeMesssage(from, to_bytes("li1ee")).has_value());

  std::vector<llarp::dht::Message> out;
  CHECK_FALSE(llarp::dht::DecodeMesssageList(from, to_bytes(""), out));
  CHECK_FALSE(llarp::dht::DecodeMesssageList(from, to_bytes("de"), out));
  CHECK_FALSE(llarp::dht::DecodeMesssageList(from, to_bytes("ld1:A1:Zee"), out));
  CHECK(out.empty());
}

TEST_CASE("DHT HandleMessage validates FindRouterMessage and FindIntroMessage edge cases", "[dht]")
{
  llarp::sodium::CryptoLibSodium crypto;
  llarp::CryptoManager crypto_mgr{&crypto};
  llarp::test::TestRouter router;

  llarp::dht::Key_t us;
  us.Fill(0x01);
  llarp::dht::Key_t from;
  from.Fill(0x02);

  ::llarp_dht_context ctx{&router};
  ctx.impl->Init(us, &router);
  ctx.impl->AllowTransit() = false;

  // FindRouterMessage: relayed exploratory lookup is rejected.
  {
    llarp::dht::FindRouterMessage msg{from, true};
    msg.exploritory = true;
    msg.txid = 101;
    std::vector<llarp::dht::Message> replies;
    CHECK_FALSE(llarp::test::run_on(
        router.logicActor(), llarp::dht::HandleMessage(msg, &ctx, replies)));
    CHECK(replies.empty());
  }

  // FindRouterMessage: relayed invalid (zero) identity is rejected.
  {
    llarp::dht::FindRouterMessage msg{from, true};
    msg.targetKey.Zero();
    msg.txid = 102;
    std::vector<llarp::dht::Message> replies;
    CHECK_FALSE(llarp::test::run_on(
        router.logicActor(), llarp::dht::HandleMessage(msg, &ctx, replies)));
  }

  // FindRouterMessage: non-relayed when AllowTransit() == false is rejected.
  {
    llarp::SecretKey sk;
    crypto.identity_keygen(sk);
    llarp::dht::FindRouterMessage msg{from, false};
    msg.targetKey = llarp::RouterID{sk.toPublic()};
    msg.txid = 103;
    std::vector<llarp::dht::Message> replies;
    CHECK_FALSE(llarp::test::run_on(
        router.logicActor(), llarp::dht::HandleMessage(msg, &ctx, replies)));
  }

  // FindRouterMessage: non-relayed with AllowTransit() == true rejects invalid identity.
  ctx.impl->AllowTransit() = true;
  {
    llarp::dht::FindRouterMessage msg{from, false};
    msg.targetKey.Zero();
    msg.txid = 104;
    std::vector<llarp::dht::Message> replies;
    CHECK_FALSE(llarp::test::run_on(
        router.logicActor(), llarp::dht::HandleMessage(msg, &ctx, replies)));
  }

  // FindIntroMessage: non-empty tagName is rejected.
  {
    llarp::dht::FindIntroMessage msg{llarp::service::Tag{"exit"}, 201};
    msg.From = from;
    std::vector<llarp::dht::Message> replies;
    CHECK_FALSE(llarp::test::run_on(
        router.logicActor(), llarp::dht::HandleMessage(msg, &ctx, replies)));
  }

  // FindIntroMessage: zero location returns an empty GotIntroMessage.
  {
    llarp::dht::FindIntroMessage msg{from, false, 0};
    msg.location.Zero();
    msg.txID = 202;
    std::vector<llarp::dht::Message> replies;
    CHECK(llarp::test::run_on(
        router.logicActor(), llarp::dht::HandleMessage(msg, &ctx, replies)));
    REQUIRE(replies.size() == 1);
    REQUIRE(std::holds_alternative<llarp::dht::GotIntroMessage>(replies[0]));
    const auto& got = std::get<llarp::dht::GotIntroMessage>(replies[0]);
    CHECK(got.txid == 202);
    CHECK(got.found.empty());
  }

  // FindIntroMessage: relayed with out-of-range relayOrder returns empty GotIntroMessage.
  {
    llarp::dht::FindIntroMessage msg{from, true, llarp::dht::IntroSetStorageRedundancy};
    msg.location.Fill(0x44);
    msg.txID = 203;
    std::vector<llarp::dht::Message> replies;
    CHECK(llarp::test::run_on(
        router.logicActor(), llarp::dht::HandleMessage(msg, &ctx, replies)));
    REQUIRE(replies.size() == 1);
    REQUIRE(std::holds_alternative<llarp::dht::GotIntroMessage>(replies[0]));
    CHECK(std::get<llarp::dht::GotIntroMessage>(replies[0]).found.empty());
  }

  // FindIntroMessage: non-relayed cache miss returns empty GotIntroMessage.
  {
    llarp::dht::FindIntroMessage msg{from, false, 0};
    msg.location.Fill(0x55);
    msg.txID = 204;
    std::vector<llarp::dht::Message> replies;
    CHECK(llarp::test::run_on(
        router.logicActor(), llarp::dht::HandleMessage(msg, &ctx, replies)));
    REQUIRE(replies.size() == 1);
    REQUIRE(std::holds_alternative<llarp::dht::GotIntroMessage>(replies[0]));
    CHECK(std::get<llarp::dht::GotIntroMessage>(replies[0]).found.empty());
  }
}

TEST_CASE("DHT PublishIntroMessage HandleMessage validates, stores, and serves IntroSets", "[dht]")
{
  llarp::sodium::CryptoLibSodium crypto;
  llarp::CryptoManager crypto_mgr{&crypto};
  llarp::test::TestRouter router;

  const auto now = router.Now();
  llarp::service::Identity id;
  id.RegenerateKeys();

  llarp::service::IntroSet iset;
  iset.addressKeys = id.pub;
  iset.timestampSignedAt = now;
  llarp::service::Introduction intro;
  intro.router.Fill(0x71);
  intro.pathID.Fill(0x72);
  intro.expiresAt = now + 5min;
  iset.intros.push_back(intro);
  const auto enc = id.EncryptAndSignIntroSet(iset, now);
  REQUIRE(enc.has_value());

  // Make our DHT key equal to the introset's target location so we are guaranteed to be closest #0.
  const llarp::dht::Key_t us{enc->derivedSigningKey.data()};
  llarp::dht::Key_t from;
  from.Fill(0x09);

  ::llarp_dht_context ctx{&router};
  ctx.impl->Init(us, &router);

  // Invalid (tampered signature) EncryptedIntroSet is rejected with empty GotIntroMessage.
  {
    auto bad = *enc;
    bad.sig.Zero();
    llarp::dht::PublishIntroMessage msg{bad, 301, true, 0};
    msg.From = from;
    std::vector<llarp::dht::Message> replies;
    CHECK(llarp::test::run_on(
        router.logicActor(), llarp::dht::HandleMessage(msg, &ctx, replies)));
    REQUIRE(replies.size() == 1);
    REQUIRE(std::holds_alternative<llarp::dht::GotIntroMessage>(replies[0]));
    CHECK(std::get<llarp::dht::GotIntroMessage>(replies[0]).found.empty());
  }

  // Valid EncryptedIntroSet when nodedb has fewer than IntroSetStorageRedundancy nodes returns
  // empty GotIntroMessage without storing.
  {
    llarp::dht::PublishIntroMessage msg{*enc, 302, true, 0};
    msg.From = from;
    std::vector<llarp::dht::Message> replies;
    CHECK(llarp::test::run_on(
        router.logicActor(), llarp::dht::HandleMessage(msg, &ctx, replies)));
    REQUIRE(replies.size() == 1);
    REQUIRE(std::holds_alternative<llarp::dht::GotIntroMessage>(replies[0]));
    CHECK(std::get<llarp::dht::GotIntroMessage>(replies[0]).found.empty());
  }

  // Populate nodedb with IntroSetStorageRedundancy RCs including `us` (exact match -> index 0).
  llarp::RouterContact self_rc;
  self_rc.pubkey = llarp::PubKey{us.as_array()};
  router.AddRC(self_rc);
  for (size_t i = 1; i < llarp::dht::IntroSetStorageRedundancy; ++i)
  {
    llarp::RouterContact peer_rc;
    peer_rc.pubkey.Fill(static_cast<byte_t>(0xA0u + i));
    router.AddRC(peer_rc);
  }

  // Relayed PublishIntroMessage with out-of-range relayOrder returns empty GotIntroMessage.
  {
    llarp::dht::PublishIntroMessage msg{*enc, 303, true, llarp::dht::IntroSetStorageRedundancy};
    msg.From = from;
    std::vector<llarp::dht::Message> replies;
    CHECK(llarp::test::run_on(
        router.logicActor(), llarp::dht::HandleMessage(msg, &ctx, replies)));
    REQUIRE(replies.size() == 1);
    REQUIRE(std::holds_alternative<llarp::dht::GotIntroMessage>(replies[0]));
    CHECK(std::get<llarp::dht::GotIntroMessage>(replies[0]).found.empty());
  }

  // Valid relayed PublishIntroMessage targeting relayOrder 0 (us) stores and acknowledges.
  {
    llarp::dht::PublishIntroMessage msg{*enc, 304, true, 0};
    msg.From = from;
    std::vector<llarp::dht::Message> replies;
    CHECK(llarp::test::run_on(
        router.logicActor(), llarp::dht::HandleMessage(msg, &ctx, replies)));
    REQUIRE(replies.size() == 1);
    REQUIRE(std::holds_alternative<llarp::dht::GotIntroMessage>(replies[0]));
    const auto& got = std::get<llarp::dht::GotIntroMessage>(replies[0]);
    CHECK(got.txid == 304);
    REQUIRE(got.found.size() == 1);
    CHECK(got.found[0] == *enc);
  }

  // Non-relayed FindIntroMessage now hits the stored IntroSet and returns it.
  {
    llarp::dht::FindIntroMessage msg{from, false, 0};
    msg.location = us;
    msg.txID = 305;
    std::vector<llarp::dht::Message> replies;
    CHECK(llarp::test::run_on(
        router.logicActor(), llarp::dht::HandleMessage(msg, &ctx, replies)));
    REQUIRE(replies.size() == 1);
    REQUIRE(std::holds_alternative<llarp::dht::GotIntroMessage>(replies[0]));
    const auto& got = std::get<llarp::dht::GotIntroMessage>(replies[0]);
    CHECK(got.txid == 305);
    REQUIRE(got.found.size() == 1);
    CHECK(got.found[0] == *enc);
  }
}

TEST_CASE("DHT GotRouter, GotIntro, and FindName HandleMessage edge cases", "[dht]")
{
  llarp::sodium::CryptoLibSodium crypto;
  llarp::CryptoManager crypto_mgr{&crypto};

  auto loop = std::make_shared<llarp::test::FakeEventLoop>();
  llarp::test::TestRouter client_router{loop, /*isServiceNode=*/false};
  llarp::test::TestRouter snode_router{loop, /*isServiceNode=*/true};

  llarp::dht::Key_t us;
  us.Fill(0x11);
  llarp::dht::Key_t from;
  from.Fill(0x22);

  ::llarp_dht_context client_ctx{&client_router};
  client_ctx.impl->Init(us, &client_router);

  ::llarp_dht_context snode_ctx{&snode_router};
  snode_ctx.impl->Init(us, &snode_router);

  // GotRouterMessage: relayed with unknown pathID returns false.
  {
    llarp::dht::GotRouterMessage msg{from, true};
    msg.pathID.Fill(0x99);
    std::vector<llarp::dht::Message> replies;
    CHECK_FALSE(llarp::test::run_on(
        client_router.logicActor(), llarp::dht::HandleMessage(msg, &client_ctx, replies)));
  }

  // GotRouterMessage: non-relayed with empty foundRCs and no pending lookup succeeds cleanly.
  {
    llarp::dht::GotRouterMessage msg{from, 401, {}, false};
    std::vector<llarp::dht::Message> replies;
    CHECK(llarp::test::run_on(
        client_router.logicActor(), llarp::dht::HandleMessage(msg, &client_ctx, replies)));
  }

  // GotIntroMessage: relayed with unknown pathID returns false.
  {
    llarp::dht::GotIntroMessage msg{from, true};
    msg.pathID.Fill(0x88);
    std::vector<llarp::dht::Message> replies;
    CHECK_FALSE(llarp::test::run_on(
        client_router.logicActor(), llarp::dht::HandleMessage(msg, &client_ctx, replies)));
  }

  // GotIntroMessage: direct with unverified EncryptedIntroSet returns false.
  {
    llarp::service::EncryptedIntroSet bad_intro;
    bad_intro.sig.Zero();
    llarp::dht::GotIntroMessage msg{std::vector<llarp::service::EncryptedIntroSet>{bad_intro}, 402};
    msg.From = from;
    std::vector<llarp::dht::Message> replies;
    CHECK_FALSE(llarp::test::run_on(
        client_router.logicActor(), llarp::dht::HandleMessage(msg, &client_ctx, replies)));
  }

  // GotIntroMessage: direct with no pending lookup returns false.
  {
    llarp::dht::GotIntroMessage msg{std::vector<llarp::service::EncryptedIntroSet>{}, 403};
    msg.From = from;
    std::vector<llarp::dht::Message> replies;
    CHECK_FALSE(llarp::test::run_on(
        client_router.logicActor(), llarp::dht::HandleMessage(msg, &client_ctx, replies)));
  }

  // FindNameMessage: rejected on non-service-node or with zero pathID.
  {
    llarp::dht::Key_t name_hash;
    name_hash.Fill(0x33);
    llarp::dht::FindNameMessage msg{from, name_hash, 404};
    msg.pathID.Fill(0x44);
    std::vector<llarp::dht::Message> replies;
    CHECK_FALSE(llarp::test::run_on(
        client_router.logicActor(), llarp::dht::HandleMessage(msg, &client_ctx, replies)));
    CHECK(replies.empty());

    llarp::dht::FindNameMessage zero_path_msg{from, name_hash, 405};
    zero_path_msg.pathID.Zero();
    CHECK_FALSE(llarp::test::run_on(
        snode_router.logicActor(), llarp::dht::HandleMessage(zero_path_msg, &snode_ctx, replies)));
    CHECK(replies.empty());

    // Service node with non-zero pathID replies with GotNameMessage.
    CHECK(llarp::test::run_on(
        snode_router.logicActor(), llarp::dht::HandleMessage(msg, &snode_ctx, replies)));
    REQUIRE(replies.size() == 1);
    REQUIRE(std::holds_alternative<llarp::dht::GotNameMessage>(replies[0]));
    CHECK(std::get<llarp::dht::GotNameMessage>(replies[0]).TxID == 404);
  }
}
