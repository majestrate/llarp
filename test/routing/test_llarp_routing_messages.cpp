#include <llarp/crypto/crypto_libsodium.hpp>
#include <llarp/dht/messages/findrouter.hpp>
#include <llarp/exit/exit_messages.hpp>
#include <llarp/messages/discard.hpp>
#include <llarp/routing/dht_message.hpp>
#include <llarp/routing/handler.hpp>
#include <llarp/routing/message_parser.hpp>
#include <llarp/routing/path_confirm_message.hpp>
#include <llarp/routing/path_latency_message.hpp>
#include <llarp/routing/path_transfer_message.hpp>
#include <llarp/routing/transfer_traffic_message.hpp>
#include <llarp/serialize.hpp>
#include <llarp/service/protocol.hpp>
#include <test_router_harness.hpp>
#include <test/actor_test_util.hpp>

#include <catch2/catch.hpp>

namespace
{
  struct RecordingRoutingHandler final : public llarp::routing::IMessageHandler
  {
    bool return_value{true};

    size_t obtain_exit_count{0};
    size_t grant_exit_count{0};
    size_t reject_exit_count{0};
    size_t transfer_traffic_count{0};
    size_t update_exit_count{0};
    size_t update_exit_verify_count{0};
    size_t close_exit_count{0};
    size_t data_discard_count{0};
    size_t path_transfer_count{0};
    size_t hidden_service_frame_count{0};
    size_t path_confirm_count{0};
    size_t path_latency_count{0};
    size_t dht_message_count{0};

    llarp::PathID_t last_from{};
    byte_t last_flags{0};
    uint64_t last_seq{0};

    llarp::runtime::Task<bool>
    HandleObtainExitMessage(const llarp::routing::ObtainExitMessage& msg, llarp::AbstractRouter*)
        override
    {
      ++obtain_exit_count;
      last_from = msg.from;
      last_flags = msg.tunnel_flags;
      last_seq = msg.S;
      co_return return_value;
    }

    llarp::runtime::Task<bool>
    HandleGrantExitMessage(const llarp::routing::GrantExitMessage& msg, llarp::AbstractRouter*)
        override
    {
      ++grant_exit_count;
      last_from = msg.from;
      last_flags = msg.tunnel_flags;
      last_seq = msg.S;
      co_return return_value;
    }

    llarp::runtime::Task<bool>
    HandleRejectExitMessage(const llarp::routing::RejectExitMessage& msg, llarp::AbstractRouter*)
        override
    {
      ++reject_exit_count;
      last_from = msg.from;
      last_flags = msg.tunnel_flags;
      last_seq = msg.S;
      co_return return_value;
    }

    llarp::runtime::Task<bool>
    HandleTransferTrafficMessage(llarp::routing::TransferTrafficMessage& msg, llarp::AbstractRouter*)
        override
    {
      ++transfer_traffic_count;
      last_from = msg.from;
      last_flags = msg.tunnel_flags;
      last_seq = msg.S;
      co_return return_value;
    }

    llarp::runtime::Task<bool>
    HandleUpdateExitMessage(const llarp::routing::UpdateExitMessage& msg, llarp::AbstractRouter*)
        override
    {
      ++update_exit_count;
      last_from = msg.from;
      last_flags = msg.tunnel_flags;
      last_seq = msg.S;
      co_return return_value;
    }

    llarp::runtime::Task<bool>
    HandleUpdateExitVerifyMessage(
        const llarp::routing::UpdateExitVerifyMessage& msg, llarp::AbstractRouter*) override
    {
      ++update_exit_verify_count;
      last_from = msg.from;
      last_flags = msg.tunnel_flags;
      last_seq = msg.S;
      co_return return_value;
    }

    llarp::runtime::Task<bool>
    HandleCloseExitMessage(const llarp::routing::CloseExitMessage& msg, llarp::AbstractRouter*)
        override
    {
      ++close_exit_count;
      last_from = msg.from;
      last_flags = msg.tunnel_flags;
      last_seq = msg.S;
      co_return return_value;
    }

    llarp::runtime::Task<bool>
    HandleDataDiscardMessage(const llarp::routing::DataDiscardMessage& msg, llarp::AbstractRouter*)
        override
    {
      ++data_discard_count;
      last_from = msg.from;
      last_flags = msg.tunnel_flags;
      last_seq = msg.S;
      co_return return_value;
    }

    llarp::runtime::Task<bool>
    HandlePathTransferMessage(
        const llarp::routing::PathTransferMessage& msg, llarp::AbstractRouter*) override
    {
      ++path_transfer_count;
      last_from = msg.from;
      last_flags = msg.tunnel_flags;
      last_seq = msg.S;
      co_return return_value;
    }

    llarp::runtime::Task<bool>
    HandleHiddenServiceFrame(llarp::service::ProtocolFrame&& msg) override
    {
      ++hidden_service_frame_count;
      last_from = msg.from;
      last_flags = msg.tunnel_flags;
      last_seq = msg.S;
      co_return return_value;
    }

    llarp::runtime::Task<bool>
    HandlePathConfirmMessage(const llarp::routing::PathConfirmMessage& msg, llarp::AbstractRouter*)
        override
    {
      ++path_confirm_count;
      last_from = msg.from;
      last_flags = msg.tunnel_flags;
      last_seq = msg.S;
      co_return return_value;
    }

    llarp::runtime::Task<bool>
    HandlePathLatencyMessage(const llarp::routing::PathLatencyMessage& msg, llarp::AbstractRouter*)
        override
    {
      ++path_latency_count;
      last_from = msg.from;
      last_flags = msg.tunnel_flags;
      last_seq = msg.S;
      co_return return_value;
    }

    llarp::runtime::Task<bool>
    HandleDHTMessage(const llarp::dht::Message&, llarp::AbstractRouter*) override
    {
      ++dht_message_count;
      co_return return_value;
    }
  };

  template <typename MsgT>
  std::vector<byte_t>
  EncodeMsg(const MsgT& msg)
  {
    std::array<byte_t, 4096> tmp{};
    std::span<byte_t> out{tmp};
    llarp::serialize::BEncode::encode_buffer(out, msg);
    const size_t written = tmp.size() - out.size();
    return std::vector<byte_t>{tmp.data(), tmp.data() + written};
  }
}  // namespace

TEST_CASE(
    "InboundMessageParser dispatches all routing message types and propagates metadata",
    "[routing]")
{
  llarp::sodium::CryptoLibSodium crypto;
  llarp::CryptoManager crypto_mgr{&crypto};
  llarp::SecretKey sk;
  crypto.identity_keygen(sk);

  llarp::routing::InboundMessageParser parser;
  RecordingRoutingHandler handler;
  llarp::runtime::Actor actor;

  auto run_parse = [&actor, &parser, &handler](
                       std::span<const byte_t> raw,
                       const llarp::PathID_t& from,
                       byte_t tunnel_flags) {
    return llarp::test::run_on(
        actor, parser.ParseMessageBuffer(raw, &handler, from, nullptr, tunnel_flags));
  };

  llarp::PathID_t from_path;
  from_path.Fill(0x42);
  constexpr byte_t flags = 0x5A;

  SECTION("PathConfirmMessage ('P')")
  {
    llarp::routing::PathConfirmMessage msg{600s};
    msg.S = 11;
    const auto encoded = EncodeMsg(msg);
    CHECK(run_parse(encoded, from_path, flags));
    CHECK(handler.path_confirm_count == 1);
    CHECK(handler.last_from == from_path);
    CHECK(handler.last_flags == flags);
    CHECK(handler.last_seq == 11);
  }

  SECTION("PathLatencyMessage ('L')")
  {
    llarp::routing::PathLatencyMessage msg;
    msg.S = 12;
    msg.T = 123456;
    msg.L = 0;
    const auto encoded = EncodeMsg(msg);
    CHECK(run_parse(encoded, from_path, flags));
    CHECK(handler.path_latency_count == 1);
    CHECK(handler.last_from == from_path);
    CHECK(handler.last_seq == 12);
  }

  SECTION("DataDiscardMessage ('D')")
  {
    llarp::PathID_t dst;
    dst.Fill(0x77);
    llarp::routing::DataDiscardMessage msg{dst, 13};
    const auto encoded = EncodeMsg(msg);
    CHECK(run_parse(encoded, from_path, flags));
    CHECK(handler.data_discard_count == 1);
    CHECK(handler.last_seq == 13);
  }

  SECTION("PathTransferMessage ('T')")
  {
    llarp::PathID_t target;
    target.Fill(0x33);
    llarp::service::ProtocolFrame frame;
    frame.F.Fill(0x11);
    frame.N.Fill(0x22);
    frame.Z.Fill(0x44);
    llarp::routing::PathTransferMessage msg{frame, target};
    msg.S = 14;
    msg.Y.fill(0x55);
    const auto encoded = EncodeMsg(msg);
    CHECK(run_parse(encoded, from_path, flags));
    CHECK(handler.path_transfer_count == 1);
    CHECK(handler.last_seq == 14);
  }

  SECTION("ProtocolFrame ('H')")
  {
    llarp::service::ProtocolFrame frame;
    frame.F.Fill(0x12);
    frame.N.Fill(0x23);
    frame.Z.Fill(0x34);
    const auto encoded = EncodeMsg(frame);
    CHECK(run_parse(encoded, from_path, flags));
    CHECK(handler.hidden_service_frame_count == 1);
    CHECK(handler.last_from == from_path);
    CHECK(handler.last_flags == flags);
  }

  SECTION("TransferTrafficMessage ('I')")
  {
    llarp::routing::TransferTrafficMessage msg;
    msg.S = 16;
    const std::array<byte_t, 8> pkt{1, 2, 3, 4, 5, 6, 7, 8};
    REQUIRE(msg.PutBuffer(pkt, 1));
    const auto encoded = EncodeMsg(msg);
    CHECK(run_parse(encoded, from_path, flags));
    CHECK(handler.transfer_traffic_count == 1);
    CHECK(handler.last_seq == 16);
  }

  SECTION("DHTMessage ('M')")
  {
    llarp::test::TestRouter router;
    llarp::routing::DHTMessage msg;
    msg.S = 17;
    llarp::RouterID target_id;
    target_id.Fill(0x02);
    msg.M.emplace_back(llarp::dht::FindRouterMessage{99, target_id});
    const auto encoded = EncodeMsg(msg);
    CHECK(llarp::test::run_on(
        actor, parser.ParseMessageBuffer(encoded, &handler, from_path, &router, flags)));
    CHECK(handler.dht_message_count == 1);
  }

  SECTION("ObtainExitMessage ('O')")
  {
    llarp::routing::ObtainExitMessage msg;
    msg.S = 18;
    msg.T = 500;
    msg.E = 1000;
    REQUIRE(msg.Sign(sk));
    const auto encoded = EncodeMsg(msg);
    CHECK(run_parse(encoded, from_path, flags));
    CHECK(handler.obtain_exit_count == 1);
    CHECK(handler.last_seq == 18);
  }

  SECTION("GrantExitMessage ('G')")
  {
    llarp::routing::GrantExitMessage msg{};
    msg.S = 19;
    msg.T = 501;
    msg.Y.fill(0x61);
    REQUIRE(msg.Sign(sk));
    const auto encoded = EncodeMsg(msg);
    CHECK(run_parse(encoded, from_path, flags));
    CHECK(handler.grant_exit_count == 1);
    CHECK(handler.last_seq == 19);
  }

  SECTION("RejectExitMessage ('J')")
  {
    llarp::routing::RejectExitMessage msg{};
    msg.S = 20;
    msg.B = 1;
    msg.T = 502;
    msg.Y.fill(0x62);
    REQUIRE(msg.Sign(sk));
    const auto encoded = EncodeMsg(msg);
    CHECK(run_parse(encoded, from_path, flags));
    CHECK(handler.reject_exit_count == 1);
    CHECK(handler.last_seq == 20);
  }

  SECTION("UpdateExitMessage ('U')")
  {
    llarp::routing::UpdateExitMessage msg{};
    msg.S = 21;
    msg.P.Fill(0x63);
    msg.T = 503;
    msg.Y.fill(0x64);
    REQUIRE(msg.Sign(sk));
    const auto encoded = EncodeMsg(msg);
    CHECK(run_parse(encoded, from_path, flags));
    CHECK(handler.update_exit_count == 1);
    CHECK(handler.last_seq == 21);
  }

  SECTION("UpdateExitVerifyMessage ('V')")
  {
    llarp::routing::UpdateExitVerifyMessage msg{};
    msg.S = 22;
    msg.T = 504;
    msg.Y.fill(0x65);
    msg.Z.Fill(0x66);
    const auto encoded = EncodeMsg(msg);
    CHECK(run_parse(encoded, from_path, flags));
    CHECK(handler.update_exit_verify_count == 1);
    CHECK(handler.last_seq == 22);
  }

  SECTION("CloseExitMessage ('C')")
  {
    llarp::routing::CloseExitMessage msg{};
    msg.S = 23;
    msg.Y.fill(0x67);
    REQUIRE(msg.Sign(sk));
    const auto encoded = EncodeMsg(msg);
    CHECK(run_parse(encoded, from_path, flags));
    CHECK(handler.close_exit_count == 1);
    CHECK(handler.last_seq == 23);
  }

  SECTION("Handler returning false propagates failure")
  {
    handler.return_value = false;
    llarp::routing::PathLatencyMessage msg;
    msg.S = 24;
    const auto encoded = EncodeMsg(msg);
    CHECK_FALSE(run_parse(encoded, from_path, flags));
    CHECK(handler.path_latency_count == 1);
  }
}

TEST_CASE("InboundMessageParser rejects malformed and unknown routing messages", "[routing]")
{
  llarp::routing::InboundMessageParser parser;
  RecordingRoutingHandler handler;
  llarp::runtime::Actor actor;
  llarp::PathID_t from_path;
  from_path.Fill(0x11);

  auto parse_str = [&actor, &parser, &handler, &from_path](std::string_view s) {
    std::vector<byte_t> bytes(s.size());
    for (size_t i = 0; i < s.size(); ++i)
      bytes[i] = static_cast<byte_t>(s[i]);
    return llarp::test::run_on(
        actor, parser.ParseMessageBuffer(bytes, &handler, from_path, nullptr, 0));
  };

  CHECK_FALSE(parse_str(""));
  CHECK_FALSE(parse_str("not-bencode"));
  CHECK_FALSE(parse_str("li1ee"));              // list instead of dict
  CHECK_FALSE(parse_str("de"));                 // empty dict
  CHECK_FALSE(parse_str("d1:B1:Pe"));           // first key != 'A'
  CHECK_FALSE(parse_str("d1:A2:PPe"));          // multi-char 'A' tag
  CHECK_FALSE(parse_str("d1:A0:e"));            // empty 'A' tag
  CHECK_FALSE(parse_str("d1:A1:Ze"));           // unknown message tag 'Z'
  CHECK_FALSE(parse_str("d1:A1:P1:Si1e"));      // truncated dict
  CHECK_FALSE(parse_str("d1:A1:O1:S3:bade"));   // wrong field type inside known message
}

TEST_CASE("Exit control messages Sign and Verify reject wrong keys and tampered fields", "[exit]")
{
  llarp::sodium::CryptoLibSodium crypto;
  llarp::CryptoManager crypto_mgr{&crypto};
  llarp::SecretKey sk;
  llarp::SecretKey other_sk;
  crypto.identity_keygen(sk);
  crypto.identity_keygen(other_sk);
  const auto pk = sk.toPublic();
  const auto other_pk = other_sk.toPublic();

  SECTION("GrantExitMessage")
  {
    llarp::routing::GrantExitMessage msg{};
    msg.S = 1;
    msg.T = 42;
    msg.Y.fill(0x10);
    REQUIRE(msg.Sign(sk));
    CHECK(msg.Verify(pk));
    CHECK_FALSE(msg.Verify(other_pk));
    msg.T = 43;
    CHECK_FALSE(msg.Verify(pk));
  }

  SECTION("RejectExitMessage")
  {
    llarp::routing::RejectExitMessage msg{};
    msg.S = 2;
    msg.B = 1;
    msg.T = 99;
    msg.Y.fill(0x20);
    REQUIRE(msg.Sign(sk));
    CHECK(msg.Verify(pk));
    CHECK_FALSE(msg.Verify(other_pk));
    msg.B = 2;
    CHECK_FALSE(msg.Verify(pk));
  }

  SECTION("UpdateExitMessage")
  {
    llarp::routing::UpdateExitMessage msg{};
    msg.S = 3;
    msg.P.Fill(0x30);
    msg.T = 100;
    msg.Y.fill(0x31);
    REQUIRE(msg.Sign(sk));
    CHECK(msg.Verify(pk));
    CHECK_FALSE(msg.Verify(other_pk));
    msg.P.Fill(0x32);
    CHECK_FALSE(msg.Verify(pk));
  }

  SECTION("CloseExitMessage")
  {
    llarp::routing::CloseExitMessage msg{};
    msg.S = 4;
    msg.Y.fill(0x40);
    REQUIRE(msg.Sign(sk));
    CHECK(msg.Verify(pk));
    CHECK_FALSE(msg.Verify(other_pk));
    msg.Y.fill(0x41);
    CHECK_FALSE(msg.Verify(pk));
  }
}
