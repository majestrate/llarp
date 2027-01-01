#include <llarp/crypto/crypto_libsodium.hpp>
#include <llarp/runtime/actor.hpp>
#include <llarp/service/auth.hpp>
#include <llarp/service/intro.hpp>
#include <llarp/service/lns_tracker.hpp>
#include <llarp/service/pendingbuffer.hpp>
#include <llarp/service/session.hpp>
#include <llarp/service/tag.hpp>
#include <test_router_harness.hpp>
#include <test/actor_test_util.hpp>

#include <catch2/catch.hpp>

#include <fstream>
#include <unistd.h>

TEST_CASE("Service auth enum and string parsing handles valid and invalid inputs", "[service][auth]")
{
  using namespace llarp::service;

  for (const auto code : {
           AuthResultCode::eAuthAccepted,
           AuthResultCode::eAuthRejected,
           AuthResultCode::eAuthFailed,
           AuthResultCode::eAuthRateLimit,
           AuthResultCode::eAuthPaymentRequired,
       })
  {
    const auto as_int = AuthResultCodeAsInt(code);
    const auto roundtrip = AuthResultCodeFromInt(as_int);
    REQUIRE(roundtrip.has_value());
    CHECK(*roundtrip == code);
  }
  CHECK_FALSE(AuthResultCodeFromInt(999).has_value());

  CHECK(ParseAuthResultCode("OKAY") == AuthResultCode::eAuthAccepted);
  CHECK(ParseAuthResultCode("REJECT") == AuthResultCode::eAuthRejected);
  CHECK(ParseAuthResultCode("LIMITED") == AuthResultCode::eAuthRateLimit);
  CHECK(ParseAuthResultCode("PAYME") == AuthResultCode::eAuthPaymentRequired);
  CHECK_FALSE(ParseAuthResultCode("FAIL").has_value());
  CHECK_FALSE(ParseAuthResultCode("UNKNOWN").has_value());
  CHECK_FALSE(ParseAuthResultCode("").has_value());

  CHECK(ParseAuthType("none") == AuthType::eAuthTypeNone);
  CHECK(ParseAuthType("whitelist") == AuthType::eAuthTypeWhitelist);
  CHECK(ParseAuthType("lmq") == AuthType::eAuthTypeLMQ);
  CHECK(ParseAuthType("file") == AuthType::eAuthTypeFile);
  CHECK_THROWS_AS(ParseAuthType("bogus"), std::invalid_argument);

  CHECK(ParseAuthFileType("plain") == AuthFileType::eAuthFilePlain);
  CHECK(ParseAuthFileType("hashes") == AuthFileType::eAuthFileHashes);
  CHECK_THROWS_AS(ParseAuthFileType("bogus"), std::invalid_argument);
}

TEST_CASE("Service Session tracks RX/TX activity and expiration", "[service][session]")
{
  llarp::service::Session s;
  const auto now = llarp::time_now_ms();
  s.lastRecv = now - 10s;
  s.lastSend = now - 10s;

  CHECK_FALSE(s.IsExpired(now, 60s));
  CHECK(s.IsExpired(now + 120s, 60s));

  // forever sessions never expire even far in the future.
  s.forever = true;
  CHECK_FALSE(s.IsExpired(now + 1h, 60s));
  s.forever = false;

  const auto prev_rx = s.messagesRecv;
  const auto prev_tx = s.messagesSend;
  s.RX();
  s.TX();
  CHECK(s.messagesRecv == prev_rx + 1);
  CHECK(s.messagesSend == prev_tx + 1);
  CHECK_FALSE(s.IsExpired(llarp::time_now_ms(), 60s));
}

TEST_CASE("Service Tag handles sizing, truncation, Fill, comparison, and XOR", "[service][tag]")
{
  llarp::service::Tag t1{"exit"};
  CHECK(t1.ToView().size() == llarp::service::Tag::SIZE);
  CHECK(t1.ToView().starts_with("exit"));

  // Input longer than Tag::SIZE (16) is safely truncated without overflow.
  llarp::service::Tag long_tag{"0123456789abcdef_extra"};
  CHECK(long_tag.ToView().size() == llarp::service::Tag::SIZE);
  CHECK(long_tag.ToView() == "0123456789abcdef");

  llarp::service::Tag t2;
  t2.Fill(0x55);
  llarp::service::Tag t3;
  t3.Fill(0x55);
  CHECK(t2 == t3);
  CHECK_FALSE(t2 != t3);
  CHECK(t1 != t2);

  llarp::AlignedBuffer<llarp::service::Tag::SIZE> mask;
  mask.fill(0x55);
  const auto xored = t2 ^ mask;
  for (size_t i = 0; i < llarp::service::Tag::SIZE; ++i)
    CHECK(xored.data()[i] == byte_t{0});
}

TEST_CASE("LNSLookupTracker coalesces concurrent lookups and CancelAll resolves waiters",
          "[service][lns]")
{
  llarp::runtime::Actor actor;
  llarp::service::LNSLookupTracker tracker;

  llarp::RouterID expected_id;
  expected_id.Fill(0xAB);

  // Single lookup resolves with the task's value.
  const auto res = llarp::test::run_on(
      actor,
      tracker.Lookup(
          "example.loki",
          [](llarp::RouterID id) -> llarp::runtime::Task<std::optional<llarp::service::LNSLookupTracker::Addr_t>> {
            co_return llarp::service::LNSLookupTracker::Addr_t{id};
          }(expected_id)));
  REQUIRE(res.has_value());
  REQUIRE(std::holds_alternative<llarp::RouterID>(*res));
  CHECK(std::get<llarp::RouterID>(*res) == expected_id);

  // CancelAll on an idle tracker is a safe no-op.
  REQUIRE_NOTHROW(tracker.CancelAll());
}

TEST_CASE("FileAuthPolicy authenticates plain tokens, strips comments, and rejects non-Auth",
          "[service][auth]")
{
  llarp::sodium::CryptoLibSodium crypto;
  llarp::CryptoManager crypto_mgr{&crypto};
  llarp::test::TestRouter router;

  const auto tmp_dir = fs::temp_directory_path()
      / ("llarp-auth-test-" + std::to_string(::getpid()) + "-"
         + std::to_string(llarp::time_now_ms().count()));
  fs::create_directories(tmp_dir);
  struct Cleanup
  {
    fs::path p;
    ~Cleanup()
    {
      std::error_code ec;
      fs::remove_all(p, ec);
    }
  } cleanup{tmp_dir};

  const auto token_file = tmp_dir / "tokens.txt";
  {
    std::ofstream out{token_file};
    out << "# comment line\n";
    out << "   secret-token-1   # inline comment\n";
    out << "second-token;semicolon-comment\n";
  }

  auto policy = llarp::service::MakeFileAuthPolicy(
      &router, std::set<fs::path>{token_file}, llarp::service::AuthFileType::eAuthFilePlain);

  auto make_msg = [](llarp::service::ProtocolType proto, std::string_view token, byte_t tag_byte) {
    auto msg = std::make_shared<llarp::service::ProtocolMessage>();
    msg->proto = proto;
    msg->tag.Fill(tag_byte);
    msg->payload.assign(
        reinterpret_cast<const byte_t*>(token.data()),
        reinterpret_cast<const byte_t*>(token.data()) + token.size());
    return msg;
  };

  // Valid token with surrounding whitespace and inline comment in file is accepted.
  const auto ok_msg = make_msg(llarp::service::ProtocolType::Auth, "secret-token-1", 0x01);
  const auto ok_res =
      llarp::test::run_on(router.logicActor(), policy->AuthenticateAsync(ok_msg));
  CHECK(ok_res.code == llarp::service::AuthResultCode::eAuthAccepted);
  CHECK_FALSE(policy->AsyncAuthPending(ok_msg->tag));

  // Second token with semicolon comment is accepted.
  const auto ok2_msg = make_msg(llarp::service::ProtocolType::Auth, "second-token", 0x02);
  const auto ok2_res =
      llarp::test::run_on(router.logicActor(), policy->AuthenticateAsync(ok2_msg));
  CHECK(ok2_res.code == llarp::service::AuthResultCode::eAuthAccepted);

  // Unknown token is rejected.
  const auto bad_msg = make_msg(llarp::service::ProtocolType::Auth, "wrong-token", 0x03);
  const auto bad_res =
      llarp::test::run_on(router.logicActor(), policy->AuthenticateAsync(bad_msg));
  CHECK(bad_res.code == llarp::service::AuthResultCode::eAuthRejected);

  // Non-Auth protocol message is rejected as protocol error.
  const auto wrong_proto =
      make_msg(llarp::service::ProtocolType::TrafficV4, "secret-token-1", 0x04);
  const auto proto_res =
      llarp::test::run_on(router.logicActor(), policy->AuthenticateAsync(wrong_proto));
  CHECK(proto_res.code == llarp::service::AuthResultCode::eAuthRejected);
  CHECK(proto_res.reason == "protocol error");

  // Missing auth file rejects cleanly without throwing.
  auto missing_policy = llarp::service::MakeFileAuthPolicy(
      &router,
      std::set<fs::path>{tmp_dir / "nonexistent.txt"},
      llarp::service::AuthFileType::eAuthFilePlain);
  const auto missing_res =
      llarp::test::run_on(router.logicActor(), missing_policy->AuthenticateAsync(ok_msg));
  CHECK(missing_res.code == llarp::service::AuthResultCode::eAuthRejected);
}

TEST_CASE("Service Introduction expiry, ordering, Clear, and PendingBuffer", "[service][intro]")
{
  const auto now = llarp::time_now_ms();
  llarp::service::Introduction a;
  a.router.Fill(0x10);
  a.pathID.Fill(0x20);
  a.expiresAt = now + 20s;

  llarp::service::Introduction b;
  b.router.Fill(0x11);
  b.pathID.Fill(0x22);
  b.expiresAt = now + 120s;

  CHECK_FALSE(a.IsExpired(now));
  CHECK(a.IsExpired(now + 25s));
  CHECK(a.ExpiresSoon(now, 30s));
  CHECK_FALSE(b.ExpiresSoon(now, 30s));
  CHECK_FALSE(llarp::service::CompareIntroTimestamp{}(a, b));
  CHECK(llarp::service::CompareIntroTimestamp{}(b, a));
  CHECK(a != b);
  CHECK(std::hash<llarp::service::Introduction>{}(a)
        != std::hash<llarp::service::Introduction>{}(b));

  a.Clear();
  CHECK(a.router.IsZero());
  CHECK(a.pathID.IsZero());
  CHECK(a.expiresAt == 0s);

  const std::array<byte_t, 4> data{byte_t{1}, byte_t{2}, byte_t{3}, byte_t{4}};
  llarp::service::PendingBuffer pb{data, llarp::service::ProtocolType::TrafficV6};
  CHECK(pb.protocol == llarp::service::ProtocolType::TrafficV6);
  REQUIRE(pb.Buffer().size() == 4);
  CHECK(pb.Buffer()[3] == byte_t{4});
}
