#include <llarp/crypto/crypto_libsodium.hpp>
#include <llarp/dht/messages/findrouter.hpp>
#include <llarp/link/session.hpp>
#include <llarp/messages/dht_immediate.hpp>
#include <llarp/messages/discard.hpp>
#include <llarp/messages/link_intro.hpp>
#include <llarp/messages/link_message_parser.hpp>
#include <llarp/messages/relay.hpp>
#include <llarp/messages/relay_commit.hpp>
#include <llarp/messages/relay_status.hpp>
#include <llarp/path/transit_hop.hpp>
#include <llarp/serialize.hpp>

#include <actor_test_util.hpp>
#include <test_router_harness.hpp>
#include <catch2/catch.hpp>

#include <array>
#include <cstring>
#include <memory>
#include <span>
#include <vector>

namespace llarp::test
{
  struct LinkMessageParserTestPeer
  {
    static bool
    ParseFrom(
        LinkMessageParser& parser,
        ILinkSession* src,
        std::span<const byte_t> buf,
        std::unique_ptr<ILinkMessage>& out)
    {
      return parser.ParseFrom(src, buf, out);
    }
  };
}  // namespace llarp::test

namespace
{
  using namespace llarp;

  struct StubLinkSession final : ILinkSession
  {
    PubKey peer{};
    bool established = true;
    bool ready = true;
    SockAddr addr{};
    RouterContact rc{};
    std::vector<LinkIntroMessage> received_lims;

    runtime::Task<void>
    Pump() override
    {
      co_return;
    }

    runtime::Task<void>
    Tick(llarp_time_t) override
    {
      co_return;
    }

    runtime::Task<DeliveryStatus>
    SendMessageBuffer(Message_t, uint16_t) override
    {
      co_return DeliveryStatus::eDeliverySuccess;
    }

    runtime::Task<void>
    Start() override
    {
      co_return;
    }

    runtime::Task<void>
    Close() override
    {
      co_return;
    }

    runtime::Task<bool>
    SendKeepAlive() override
    {
      co_return true;
    }

    bool
    IsEstablished() const override
    {
      return established;
    }

    bool
    IsReady() const override
    {
      return ready;
    }

    bool
    TimedOut(llarp_time_t) const override
    {
      return false;
    }

    PubKey
    GetPubKey() const override
    {
      return peer;
    }

    const SockAddr&
    GetRemoteEndpoint() const override
    {
      return addr;
    }

    RouterContact
    GetRemoteRC() const override
    {
      return rc;
    }

    size_t
    SendQueueBacklog() const override
    {
      return 0;
    }

    ILinkLayer*
    GetLinkLayer() const override
    {
      return nullptr;
    }

    runtime::Task<bool>
    RenegotiateSession() override
    {
      co_return true;
    }

    bool
    ShouldPing() const override
    {
      return false;
    }

    SessionStats
    GetSessionStats() const override
    {
      return {};
    }

    bool
    IsInbound() const override
    {
      return false;
    }

    runtime::Task<void>
    HandlePlaintext() override
    {
      co_return;
    }

    runtime::Task<bool>
    HandleLIM(const LinkIntroMessage& msg) override
    {
      received_lims.push_back(msg);
      co_return true;
    }
  };

  struct RecordingHop final : path::TransitHop
  {
    struct Captured
    {
      std::vector<byte_t> payload;
      TunnelNonce nonce{};
      uint64_t version = 0;
    };

    std::vector<Captured> upstream;
    std::vector<Captured> downstream;

    explicit RecordingHop(runtime::Actor& actor) : path::TransitHop(actor)
    {}

    runtime::Task<bool>
    HandleUpstream(std::vector<byte_t> X, TunnelNonce Y, AbstractRouter*, uint64_t version) override
    {
      upstream.push_back(Captured{.payload = std::move(X), .nonce = Y, .version = version});
      return runtime::make_ready_task(true);
    }

    runtime::Task<bool>
    HandleDownstream(
        std::vector<byte_t> X, TunnelNonce Y, AbstractRouter*, uint64_t version) override
    {
      downstream.push_back(Captured{.payload = std::move(X), .nonce = Y, .version = version});
      return runtime::make_ready_task(true);
    }
  };

  std::span<const byte_t>
  EncodeLinkMessage(const ILinkMessage& msg, std::array<byte_t, MAX_LINK_MSG_SIZE>& tmp)
  {
    auto storage = std::span<byte_t>{tmp};
    auto buf = storage;
    serialize::Encode(buf, msg);
    return span_consumed(storage, buf);
  }

  void
  SignLinkIntro(
      LinkIntroMessage& lim, const SecretKey& key, std::array<byte_t, MAX_LINK_MSG_SIZE>& tmp)
  {
    lim.Z.Zero();
    const auto wire = EncodeLinkMessage(lim, tmp);
    REQUIRE(CryptoManager::instance()->sign(lim.Z, key, wire));
  }

  bool
  VerifyLinkIntroSignature(const LinkIntroMessage& lim, std::array<byte_t, MAX_LINK_MSG_SIZE>& tmp)
  {
    LinkIntroMessage copy = lim;
    copy.Z.Zero();
    const auto wire = EncodeLinkMessage(copy, tmp);
    return CryptoManager::instance()->verify(lim.rc.pubkey, wire, lim.Z);
  }

  std::array<EncryptedFrame, 8>
  MakeTestFrames(byte_t seed)
  {
    std::array<EncryptedFrame, 8> frames;
    for (size_t i = 0; i < frames.size(); ++i)
    {
      std::vector<byte_t> body(128 + i * 16, static_cast<byte_t>(seed + i));
      static_cast<Encrypted<EncryptedFrameSize>&>(frames[i]) = std::span<const byte_t>{body};
    }
    return frames;
  }
}  // namespace

TEST_CASE("LinkMessageParser serialize/deserialize round-trips all link message types", "[link]")
{
  sodium::CryptoLibSodium crypto_impl;
  CryptoManager crypto_mgr(&crypto_impl);

  LinkMessageParser parser{nullptr};
  StubLinkSession session{};
  Randomize(session.peer);
  std::array<byte_t, MAX_LINK_MSG_SIZE> wire_buf;

  SECTION("LinkIntroMessage")
  {
    SecretKey sign_key{};
    SecretKey enc_key{};
    crypto_mgr.instance()->identity_keygen(sign_key);
    crypto_mgr.instance()->encryption_keygen(enc_key);

    LinkIntroMessage lim1{};
    Randomize(lim1.N);
    lim1.P = 60000;
    lim1.rc.pubkey = sign_key.toPublic();
    lim1.rc.enckey = enc_key.toPublic();
    lim1.rc.version = 1;
    lim1.rc.last_updated = llarp::time_now_ms();
    lim1.rc.netID = NetID(reinterpret_cast<const byte_t*>("test0001"));
    lim1.rc.SetNick("alice");
    REQUIRE(lim1.rc.Sign(sign_key));
    SignLinkIntro(lim1, sign_key, wire_buf);

    const auto wire1 = EncodeLinkMessage(lim1, wire_buf);
    std::unique_ptr<ILinkMessage> parsed1;
    REQUIRE(llarp::test::LinkMessageParserTestPeer::ParseFrom(parser, &session, wire1, parsed1));
    REQUIRE(parsed1 != nullptr);
    auto* got1 = dynamic_cast<LinkIntroMessage*>(parsed1.get());
    REQUIRE(got1 != nullptr);
    CHECK(got1->session == &session);
    CHECK(got1->N == lim1.N);
    CHECK(got1->P == lim1.P);
    CHECK(got1->Z == lim1.Z);
    CHECK(got1->version == 0);
    CHECK(got1->rc.pubkey == lim1.rc.pubkey);
    CHECK(got1->rc.enckey == lim1.rc.enckey);
    CHECK(got1->rc.netID == lim1.rc.netID);
    CHECK(got1->rc.Nick() == "alice");
    CHECK(got1->rc.last_updated == lim1.rc.last_updated);
    CHECK(got1->rc.version == 1);
    CHECK(got1->rc.signature == lim1.rc.signature);
    CHECK(got1->rc.VerifySignature());
    CHECK(VerifyLinkIntroSignature(*got1, wire_buf));

    // Follow up with a second v1 RC (default netID) on the same parser to verify holder reuse.
    LinkIntroMessage lim2{};
    Randomize(lim2.N);
    lim2.P = 45000;
    lim2.rc.pubkey = sign_key.toPublic();
    lim2.rc.enckey = enc_key.toPublic();
    lim2.rc.version = 1;
    lim2.rc.last_updated = llarp::time_now_ms();
    lim2.rc.SetNick("bob");
    REQUIRE(lim2.rc.Sign(sign_key));
    SignLinkIntro(lim2, sign_key, wire_buf);

    const auto wire2 = EncodeLinkMessage(lim2, wire_buf);
    std::unique_ptr<ILinkMessage> parsed2;
    REQUIRE(llarp::test::LinkMessageParserTestPeer::ParseFrom(parser, &session, wire2, parsed2));
    auto* got2 = dynamic_cast<LinkIntroMessage*>(parsed2.get());
    REQUIRE(got2 != nullptr);
    CHECK(got2->session == &session);
    CHECK(got2->N == lim2.N);
    CHECK(got2->P == lim2.P);
    CHECK(got2->Z == lim2.Z);
    CHECK(got2->version == 0);
    CHECK(got2->rc.version == 1);
    CHECK(got2->rc.Nick() == "bob");
    CHECK(got2->rc.netID == NetID::DefaultValue());
    CHECK(got2->rc.signature == lim2.rc.signature);
    CHECK(got2->rc.VerifySignature());
    CHECK(got2->rc.Verify(llarp::time_now_ms()));
    CHECK(VerifyLinkIntroSignature(*got2, wire_buf));
  }

  SECTION("RelayUpstreamMessage (ECN v1 and legacy v0)")
  {
    RelayUpstreamMessage msg_v1{};
    msg_v1.version = RELAY_VERSION_ECN;
    Randomize(msg_v1.pathid);
    const auto orig_pathid_v1 = msg_v1.pathid;
    msg_v1.Y.fill(0xFF);
    Randomize(msg_v1);
    CHECK(msg_v1.pathid == orig_pathid_v1);
    for (size_t i = TUNNEL_NONCE_TRAILING_OFFSET; i < TUNNONCESIZE; ++i)
      CHECK(msg_v1.Y[i] == byte_t{0});
    std::vector<byte_t> payload_v1(1024, byte_t{0x5A});
    msg_v1.X = std::span<const byte_t>{payload_v1};

    const auto wire_v1 = EncodeLinkMessage(msg_v1, wire_buf);
    std::unique_ptr<ILinkMessage> parsed;
    REQUIRE(llarp::test::LinkMessageParserTestPeer::ParseFrom(parser, &session, wire_v1, parsed));
    auto* got_v1 = dynamic_cast<RelayUpstreamMessage*>(parsed.get());
    REQUIRE(got_v1 != nullptr);
    CHECK(got_v1->session == &session);
    CHECK(got_v1->version == RELAY_VERSION_ECN);
    CHECK(got_v1->pathid == msg_v1.pathid);
    CHECK(got_v1->Y == msg_v1.Y);
    CHECK(got_v1->X == msg_v1.X);

    RelayUpstreamMessage msg_v0{};
    msg_v0.version = RELAY_VERSION_LEGACY;
    Randomize(msg_v0.pathid);
    const auto orig_pathid_v0 = msg_v0.pathid;
    Randomize(msg_v0);
    CHECK(msg_v0.pathid == orig_pathid_v0);
    std::vector<byte_t> payload_v0(384, byte_t{0xA5});
    msg_v0.X = std::span<const byte_t>{payload_v0};

    const auto wire_v0 = EncodeLinkMessage(msg_v0, wire_buf);
    std::unique_ptr<ILinkMessage> parsed_v0;
    REQUIRE(llarp::test::LinkMessageParserTestPeer::ParseFrom(parser, &session, wire_v0, parsed_v0));
    auto* got_v0 = dynamic_cast<RelayUpstreamMessage*>(parsed_v0.get());
    REQUIRE(got_v0 != nullptr);
    CHECK(got_v0->session == &session);
    CHECK(got_v0->version == RELAY_VERSION_LEGACY);
    CHECK(got_v0->pathid == msg_v0.pathid);
    CHECK(got_v0->Y == msg_v0.Y);
    CHECK(got_v0->X == msg_v0.X);
  }

  SECTION("RelayDownstreamMessage (ECN v1 and legacy v0)")
  {
    RelayDownstreamMessage msg_v1{};
    msg_v1.version = RELAY_VERSION_ECN;
    Randomize(msg_v1.pathid);
    const auto orig_pathid_v1 = msg_v1.pathid;
    msg_v1.Y.fill(0xFF);
    Randomize(msg_v1);
    CHECK(msg_v1.pathid == orig_pathid_v1);
    for (size_t i = TUNNEL_NONCE_TRAILING_OFFSET; i < TUNNONCESIZE; ++i)
      CHECK(msg_v1.Y[i] == byte_t{0});
    std::vector<byte_t> payload_v1(900, byte_t{0x33});
    msg_v1.X = std::span<const byte_t>{payload_v1};

    const auto wire_v1 = EncodeLinkMessage(msg_v1, wire_buf);
    std::unique_ptr<ILinkMessage> parsed;
    REQUIRE(llarp::test::LinkMessageParserTestPeer::ParseFrom(parser, &session, wire_v1, parsed));
    auto* got_v1 = dynamic_cast<RelayDownstreamMessage*>(parsed.get());
    REQUIRE(got_v1 != nullptr);
    CHECK(got_v1->session == &session);
    CHECK(got_v1->version == RELAY_VERSION_ECN);
    CHECK(got_v1->pathid == msg_v1.pathid);
    CHECK(got_v1->Y == msg_v1.Y);
    CHECK(got_v1->X == msg_v1.X);

    RelayDownstreamMessage msg_v0{};
    msg_v0.version = RELAY_VERSION_LEGACY;
    Randomize(msg_v0.pathid);
    const auto orig_pathid_v0 = msg_v0.pathid;
    Randomize(msg_v0);
    CHECK(msg_v0.pathid == orig_pathid_v0);
    std::vector<byte_t> payload_v0(128, byte_t{0x77});
    msg_v0.X = std::span<const byte_t>{payload_v0};

    const auto wire_v0 = EncodeLinkMessage(msg_v0, wire_buf);
    std::unique_ptr<ILinkMessage> parsed_v0;
    REQUIRE(llarp::test::LinkMessageParserTestPeer::ParseFrom(parser, &session, wire_v0, parsed_v0));
    auto* got_v0 = dynamic_cast<RelayDownstreamMessage*>(parsed_v0.get());
    REQUIRE(got_v0 != nullptr);
    CHECK(got_v0->session == &session);
    CHECK(got_v0->version == RELAY_VERSION_LEGACY);
    CHECK(got_v0->pathid == msg_v0.pathid);
    CHECK(got_v0->Y == msg_v0.Y);
    CHECK(got_v0->X == msg_v0.X);
  }

  SECTION("DHTImmediateMessage (repeated calls do not accumulate stale messages)")
  {
    RouterID target1{};
    RouterID target2{};
    RouterID target3{};
    Randomize(target1);
    Randomize(target2);
    Randomize(target3);

    DHTImmediateMessage msg1{};
    msg1.msgs.emplace_back(std::make_unique<dht::FindRouterMessage>(101, target1));
    msg1.msgs.emplace_back(std::make_unique<dht::FindRouterMessage>(102, target2));

    const auto wire1 = EncodeLinkMessage(msg1, wire_buf);
    std::unique_ptr<ILinkMessage> parsed1;
    REQUIRE(llarp::test::LinkMessageParserTestPeer::ParseFrom(parser, &session, wire1, parsed1));
    auto* got1 = dynamic_cast<DHTImmediateMessage*>(parsed1.get());
    REQUIRE(got1 != nullptr);
    CHECK(got1->session == &session);
    REQUIRE(got1->msgs.size() == 2);
    auto* fr1 = dynamic_cast<dht::FindRouterMessage*>(got1->msgs[0].get());
    auto* fr2 = dynamic_cast<dht::FindRouterMessage*>(got1->msgs[1].get());
    REQUIRE(fr1 != nullptr);
    REQUIRE(fr2 != nullptr);
    CHECK(fr1->txid == 101);
    CHECK(fr1->targetKey == target1);
    CHECK(fr2->txid == 102);
    CHECK(fr2->targetKey == target2);

    DHTImmediateMessage msg2{};
    msg2.msgs.emplace_back(std::make_unique<dht::FindRouterMessage>(203, target3));

    const auto wire2 = EncodeLinkMessage(msg2, wire_buf);
    std::unique_ptr<ILinkMessage> parsed2;
    REQUIRE(llarp::test::LinkMessageParserTestPeer::ParseFrom(parser, &session, wire2, parsed2));
    auto* got2 = dynamic_cast<DHTImmediateMessage*>(parsed2.get());
    REQUIRE(got2 != nullptr);
    REQUIRE(got2->msgs.size() == 1);
    auto* fr3 = dynamic_cast<dht::FindRouterMessage*>(got2->msgs[0].get());
    REQUIRE(fr3 != nullptr);
    CHECK(fr3->txid == 203);
    CHECK(fr3->targetKey == target3);
  }

  SECTION("LR_CommitMessage")
  {
    LR_CommitMessage msg1{MakeTestFrames(0x10)};
    const auto wire1 = EncodeLinkMessage(msg1, wire_buf);

    std::unique_ptr<ILinkMessage> parsed1;
    REQUIRE(llarp::test::LinkMessageParserTestPeer::ParseFrom(parser, &session, wire1, parsed1));
    auto* got1 = dynamic_cast<LR_CommitMessage*>(parsed1.get());
    REQUIRE(got1 != nullptr);
    CHECK(got1->session == &session);
    CHECK(got1->version == 0);
    PathID_t expected_pathid{};
    expected_pathid.Fill('c');
    CHECK(got1->pathid == expected_pathid);
    for (size_t i = 0; i < msg1.frames.size(); ++i)
      CHECK(got1->frames[i] == msg1.frames[i]);

    // Second commit with distinct frame contents on the same parser.
    LR_CommitMessage msg2{MakeTestFrames(0x80)};
    const auto wire2 = EncodeLinkMessage(msg2, wire_buf);
    std::unique_ptr<ILinkMessage> parsed2;
    REQUIRE(llarp::test::LinkMessageParserTestPeer::ParseFrom(parser, &session, wire2, parsed2));
    auto* got2 = dynamic_cast<LR_CommitMessage*>(parsed2.get());
    REQUIRE(got2 != nullptr);
    for (size_t i = 0; i < msg2.frames.size(); ++i)
      CHECK(got2->frames[i] == msg2.frames[i]);
  }

  SECTION("LR_StatusMessage")
  {
    LR_StatusMessage msg1{MakeTestFrames(0x20)};
    Randomize(msg1.pathid);
    msg1.status = LR_StatusRecord::SUCCESS;
    const auto wire1 = EncodeLinkMessage(msg1, wire_buf);

    std::unique_ptr<ILinkMessage> parsed1;
    REQUIRE(llarp::test::LinkMessageParserTestPeer::ParseFrom(parser, &session, wire1, parsed1));
    auto* got1 = dynamic_cast<LR_StatusMessage*>(parsed1.get());
    REQUIRE(got1 != nullptr);
    CHECK(got1->session == &session);
    CHECK(got1->pathid == msg1.pathid);
    CHECK(got1->status == LR_StatusRecord::SUCCESS);
    CHECK(got1->version == 0);
    for (size_t i = 0; i < msg1.frames.size(); ++i)
      CHECK(got1->frames[i] == msg1.frames[i]);

    LR_StatusMessage msg2{MakeTestFrames(0x90)};
    Randomize(msg2.pathid);
    msg2.status = LR_StatusRecord::FAIL_CONGESTION;
    const auto wire2 = EncodeLinkMessage(msg2, wire_buf);
    std::unique_ptr<ILinkMessage> parsed2;
    REQUIRE(llarp::test::LinkMessageParserTestPeer::ParseFrom(parser, &session, wire2, parsed2));
    auto* got2 = dynamic_cast<LR_StatusMessage*>(parsed2.get());
    REQUIRE(got2 != nullptr);
    CHECK(got2->pathid == msg2.pathid);
    CHECK(got2->status == LR_StatusRecord::FAIL_CONGESTION);
    for (size_t i = 0; i < msg2.frames.size(); ++i)
      CHECK(got2->frames[i] == msg2.frames[i]);
  }

  SECTION("DiscardMessage")
  {
    DiscardMessage msg{};
    const auto wire = EncodeLinkMessage(msg, wire_buf);

    std::unique_ptr<ILinkMessage> parsed;
    REQUIRE(llarp::test::LinkMessageParserTestPeer::ParseFrom(parser, &session, wire, parsed));
    auto* got = dynamic_cast<DiscardMessage*>(parsed.get());
    REQUIRE(got != nullptr);
    CHECK(got->session == &session);
  }
}

TEST_CASE("LinkMessageParser rejects invalid inputs and enforces session readiness", "[link]")
{
  sodium::CryptoLibSodium crypto_impl;
  CryptoManager crypto_mgr(&crypto_impl);

  LinkMessageParser parser{nullptr};
  StubLinkSession session{};
  Randomize(session.peer);
  std::array<byte_t, MAX_LINK_MSG_SIZE> wire_buf;

  DiscardMessage discard{};
  std::array<byte_t, MAX_LINK_MSG_SIZE> discard_buf;
  const auto discard_wire = EncodeLinkMessage(discard, discard_buf);

  // Null session rejected.
  {
    std::unique_ptr<ILinkMessage> parsed;
    CHECK_FALSE(
        llarp::test::LinkMessageParserTestPeer::ParseFrom(parser, nullptr, discard_wire, parsed));
    CHECK(parsed == nullptr);
  }

  // Non-LIM rejected before session is ready, while LIM is accepted.
  {
    session.ready = false;
    std::unique_ptr<ILinkMessage> parsed;
    CHECK_FALSE(
        llarp::test::LinkMessageParserTestPeer::ParseFrom(parser, &session, discard_wire, parsed));

    SecretKey sign_key{};
    SecretKey enc_key{};
    crypto_mgr.instance()->identity_keygen(sign_key);
    crypto_mgr.instance()->encryption_keygen(enc_key);

    LinkIntroMessage lim{};
    Randomize(lim.N);
    lim.P = 60000;
    lim.rc.pubkey = sign_key.toPublic();
    lim.rc.enckey = enc_key.toPublic();
    lim.rc.version = 1;
    lim.rc.last_updated = llarp::time_now_ms();
    REQUIRE(lim.rc.Sign(sign_key));
    SignLinkIntro(lim, sign_key, wire_buf);

    const auto lim_wire = EncodeLinkMessage(lim, wire_buf);
    REQUIRE(llarp::test::LinkMessageParserTestPeer::ParseFrom(parser, &session, lim_wire, parsed));
    auto* got = dynamic_cast<LinkIntroMessage*>(parsed.get());
    REQUIRE(got != nullptr);
    CHECK(got->rc.Verify(llarp::time_now_ms()));
    CHECK(VerifyLinkIntroSignature(*got, wire_buf));
    session.ready = true;
  }

  // Empty, non-dict, missing type, unknown type, and truncated payload all fail cleanly.
  {
    std::unique_ptr<ILinkMessage> parsed;
    CHECK_FALSE(llarp::test::LinkMessageParserTestPeer::ParseFrom(parser, &session, {}, parsed));

    const std::string_view not_dict = "l1:ae";
    CHECK_FALSE(
        llarp::test::LinkMessageParserTestPeer::ParseFrom(parser, &session, to_const_span(not_dict), parsed));

    const std::string_view no_type = "d1:bi1ee";
    CHECK_FALSE(
        llarp::test::LinkMessageParserTestPeer::ParseFrom(parser, &session, to_const_span(no_type), parsed));

    const std::string_view unknown_type = "d1:a1:<e";
    CHECK_FALSE(llarp::test::LinkMessageParserTestPeer::ParseFrom(
        parser, &session, to_const_span(unknown_type), parsed));

    RelayUpstreamMessage valid_up{};
    valid_up.version = RELAY_VERSION_ECN;
    Randomize(valid_up.pathid);
    Randomize(valid_up);
    valid_up.X = std::vector<byte_t>(64, byte_t{0xEF});
    const auto valid_wire = EncodeLinkMessage(valid_up, wire_buf);

    // Truncated relay message fails without breaking subsequent valid parses on the same parser.
    CHECK_FALSE(llarp::test::LinkMessageParserTestPeer::ParseFrom(
        parser, &session, valid_wire.first(valid_wire.size() - 5), parsed));

    REQUIRE(llarp::test::LinkMessageParserTestPeer::ParseFrom(parser, &session, valid_wire, parsed));
    auto* got = dynamic_cast<RelayUpstreamMessage*>(parsed.get());
    REQUIRE(got != nullptr);
    CHECK(got->pathid == valid_up.pathid);
    CHECK(got->Y == valid_up.Y);
    CHECK(got->X == valid_up.X);
  }
}

TEST_CASE("LinkMessageParser repeated ProcessFrom calls preserve integrity after moves", "[link]")
{
  sodium::CryptoLibSodium crypto_impl;
  CryptoManager crypto_mgr(&crypto_impl);

  llarp::test::TestRouter router;
  auto& logicActor = router.logicActor();

  StubLinkSession session{};
  Randomize(session.peer);
  LinkMessageParser parser{&router};
  std::array<byte_t, MAX_LINK_MSG_SIZE> wire_buf;

  // 1. Repeated LinkIntroMessage: custom netID followed by RC omitting "i" must reset netID.
  SecretKey sign_key1{};
  SecretKey enc_key1{};
  crypto_mgr.instance()->identity_keygen(sign_key1);
  crypto_mgr.instance()->encryption_keygen(enc_key1);

  LinkIntroMessage lim1{};
  Randomize(lim1.N);
  lim1.P = 60000;
  lim1.rc.pubkey = sign_key1.toPublic();
  lim1.rc.enckey = enc_key1.toPublic();
  lim1.rc.version = 1;
  lim1.rc.last_updated = llarp::time_now_ms();
  lim1.rc.netID = NetID(reinterpret_cast<const byte_t*>("custom01"));
  REQUIRE(lim1.rc.Sign(sign_key1));
  SignLinkIntro(lim1, sign_key1, wire_buf);
  const auto lim1_wire = EncodeLinkMessage(lim1, wire_buf);

  SecretKey sign_key2{};
  SecretKey enc_key2{};
  crypto_mgr.instance()->identity_keygen(sign_key2);
  crypto_mgr.instance()->encryption_keygen(enc_key2);

  const auto now = llarp::time_now_ms();
  std::array<byte_t, MAX_RC_SIZE> rc2_dict_buf;
  bt_dict_producer rc2_dict{reinterpret_cast<char*>(rc2_dict_buf.data()), rc2_dict_buf.size()};
  rc2_dict.append_list("a");
  // Omit "i" intentionally to verify holder->i.rc.netID does not leak from lim1.
  rc2_dict.append("k", sign_key2.toPublic());
  rc2_dict.append("p", enc_key2.toPublic());
  rc2_dict.append_list("s");
  rc2_dict.append("u", static_cast<uint64_t>(now.count()));
  rc2_dict.append("v", uint64_t{1});
  const auto rc2_dict_view = rc2_dict.view<byte_t>();

  Signature rc2_sig{};
  REQUIRE(CryptoManager::instance()->sign(rc2_sig, sign_key2, rc2_dict_view));

  KeyExchangeNonce lim2_nonce{};
  Randomize(lim2_nonce);
  const auto encode_lim2 = [&](const Signature& outer_sig,
                               std::array<byte_t, MAX_LINK_MSG_SIZE>& out_buf) {
    bt_dict_producer out{reinterpret_cast<char*>(out_buf.data()), out_buf.size()};
    out.append("a", "i");
    out.append("n", lim2_nonce);
    out.append("p", uint64_t{60000});
    {
      auto rc_list = out.append_list("r");
      rc_list.append(uint64_t{1});
      rc_list.append(std::span<const byte_t>{rc2_sig});
      rc_list.append_encoded(
          std::string_view{reinterpret_cast<const char*>(rc2_dict_view.data()), rc2_dict_view.size()});
    }
    out.append("v", uint64_t{0});
    out.append("z", outer_sig);
    return out.view<byte_t>();
  };

  std::array<byte_t, MAX_LINK_MSG_SIZE> lim2_buf;
  Signature lim2_outer_sig{};
  const auto lim2_unsigned = encode_lim2(lim2_outer_sig, lim2_buf);
  REQUIRE(CryptoManager::instance()->sign(lim2_outer_sig, sign_key2, lim2_unsigned));
  const auto lim2_view = encode_lim2(lim2_outer_sig, lim2_buf);

  REQUIRE(llarp::test::run_on(logicActor, parser.ProcessFrom(&session, lim1_wire)));
  REQUIRE(llarp::test::run_on(logicActor, parser.ProcessFrom(&session, lim2_view)));
  REQUIRE(session.received_lims.size() == 2);
  CHECK(session.received_lims[0].rc.netID == lim1.rc.netID);
  CHECK(session.received_lims[0].rc.VerifySignature());
  CHECK(VerifyLinkIntroSignature(session.received_lims[0], wire_buf));
  CHECK(session.received_lims[1].rc.netID == NetID::DefaultValue());
  CHECK(session.received_lims[1].rc.pubkey == sign_key2.toPublic());
  CHECK(session.received_lims[1].rc.Verify(llarp::time_now_ms()));
  CHECK(VerifyLinkIntroSignature(session.received_lims[1], wire_buf));

  // 2. Repeated RelayUpstreamMessage, RelayDownstreamMessage, and DiscardMessage after moves.
  auto hop = std::make_shared<RecordingHop>(logicActor);
  PathID_t up_id{};
  PathID_t down_id{};
  Randomize(up_id);
  Randomize(down_id);
  hop->info.downstream = RouterID{session.peer};
  hop->info.upstream = RouterID{session.peer};
  hop->info.rxID = up_id;
  hop->info.txID = down_id;
  llarp::test::run_fn(logicActor, [&] { router.pathContext().PutTransitHop(hop); });

  RelayUpstreamMessage up1{};
  up1.version = RELAY_VERSION_ECN;
  up1.pathid = up_id;
  Randomize(up1);
  up1.X = std::vector<byte_t>(1024, byte_t{0xAA});

  RelayUpstreamMessage up2{};
  up2.version = RELAY_VERSION_LEGACY;
  up2.pathid = up_id;
  Randomize(up2);
  up2.X = std::vector<byte_t>(512, byte_t{0xBB});

  RelayDownstreamMessage down1{};
  down1.version = RELAY_VERSION_ECN;
  down1.pathid = down_id;
  Randomize(down1);
  down1.X = std::vector<byte_t>(768, byte_t{0xCC});

  RelayDownstreamMessage down2{};
  down2.version = RELAY_VERSION_LEGACY;
  down2.pathid = down_id;
  Randomize(down2);
  down2.X = std::vector<byte_t>(256, byte_t{0xDD});

  DiscardMessage discard{};

  REQUIRE(llarp::test::run_on(
      logicActor, parser.ProcessFrom(&session, EncodeLinkMessage(up1, wire_buf))));
  REQUIRE(llarp::test::run_on(
      logicActor, parser.ProcessFrom(&session, EncodeLinkMessage(discard, wire_buf))));
  REQUIRE(llarp::test::run_on(
      logicActor, parser.ProcessFrom(&session, EncodeLinkMessage(up2, wire_buf))));
  REQUIRE(llarp::test::run_on(
      logicActor, parser.ProcessFrom(&session, EncodeLinkMessage(down1, wire_buf))));
  REQUIRE(llarp::test::run_on(
      logicActor, parser.ProcessFrom(&session, EncodeLinkMessage(down2, wire_buf))));

  REQUIRE(hop->upstream.size() == 2);
  CHECK(hop->upstream[0].version == RELAY_VERSION_ECN);
  CHECK(hop->upstream[0].payload == std::vector<byte_t>(1024, byte_t{0xAA}));
  CHECK(hop->upstream[0].nonce == up1.Y);
  CHECK(hop->upstream[1].version == RELAY_VERSION_LEGACY);
  CHECK(hop->upstream[1].payload == std::vector<byte_t>(512, byte_t{0xBB}));
  CHECK(hop->upstream[1].nonce == up2.Y);

  REQUIRE(hop->downstream.size() == 2);
  CHECK(hop->downstream[0].version == RELAY_VERSION_ECN);
  CHECK(hop->downstream[0].payload == std::vector<byte_t>(768, byte_t{0xCC}));
  CHECK(hop->downstream[0].nonce == down1.Y);
  CHECK(hop->downstream[1].version == RELAY_VERSION_LEGACY);
  CHECK(hop->downstream[1].payload == std::vector<byte_t>(256, byte_t{0xDD}));
  CHECK(hop->downstream[1].nonce == down2.Y);
}
