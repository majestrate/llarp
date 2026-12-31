#include <actor_test_util.hpp>
#include <llarp/exit/exit_messages.hpp>
#include <llarp/routing/handler.hpp>
#include <llarp/routing/message_parser.hpp>
#include <llarp/routing/path_transfer_message.hpp>
#include <llarp/routing/transfer_traffic_message.hpp>
#include <llarp/serialize.hpp>

#include <array>
#include <string_view>
#include <catch2/catch.hpp>

using TransferTrafficMessage = llarp::routing::TransferTrafficMessage;

TEST_CASE("TransferTrafficMessage", "[TransferTrafficMessage]")
{
  TransferTrafficMessage msg;

  SECTION("Put buffer overflow")
  {
    std::array<byte_t, llarp::routing::MaxExitMTU* 2> tmp = {{0}};
    std::span<byte_t> buf(tmp);
    REQUIRE_FALSE(msg.PutBuffer(buf, 1));
  }

  SECTION("Put buffer")
  {
    std::array<byte_t, llarp::routing::MaxExitMTU> tmp = {{0}};
    std::span<byte_t> buf(tmp);
    REQUIRE(msg.PutBuffer(buf, 1));
  }
}

TEST_CASE("PathTransferMessage and ProtocolFrame total_size matches BEncode", "[routing]")
{
  llarp::routing::PathTransferMessage msg;
  msg.P.Fill(0x11);
  msg.Y.fill(0x22);
  msg.S = 0;

  SECTION("minimal optional fields")
  {
    msg.T.version = 0;
    msg.T.F.Fill(0x33);
    msg.T.Z.Fill(0x44);
    REQUIRE(msg.T.total_size() == llarp::routing::MessageView{msg.T}.total_size());
    REQUIRE(msg.total_size() == llarp::routing::MessageView{msg}.total_size());
  }

  SECTION("all optional fields populated")
  {
    msg.S = 123456789;
    msg.T.version = llarp::constants::proto_version;
    msg.T.C.fill(0x55);
    std::array<byte_t, 1450> payload{};
    payload.fill(0x66);
    msg.T.D = llarp::service::ProtocolFrame::Encrypted_t{payload.data(), payload.size()};
    msg.T.F.Fill(0x77);
    msg.T.N.Fill(0x88);
    msg.T.R = 42;
    msg.T.T.Fill(0x99);
    msg.T.Z.Fill(0xaa);
    REQUIRE(msg.T.total_size() == llarp::routing::MessageView{msg.T}.total_size());
    REQUIRE(msg.total_size() == llarp::routing::MessageView{msg}.total_size());
  }
}

TEST_CASE(
    "InboundMessageParser rejects empty, short, and non-dict buffers without throwing",
    "[routing]")
{
  llarp::runtime::Actor actor;
  actor.start("test-msg-parser");

  llarp::routing::InboundMessageParser parser{};
  const llarp::PathID_t from{};

  const std::array<byte_t, 1> shortDict{byte_t{'d'}};
  const std::array<byte_t, 2> listPayload{byte_t{'l'}, byte_t{'e'}};
  const std::array<byte_t, 3> garbage{byte_t{'x'}, byte_t{'y'}, byte_t{'z'}};

  bool res = true;
  REQUIRE_NOTHROW(
      res = llarp::test::run_on(
          actor, parser.ParseMessageBuffer(std::span<const byte_t>{}, nullptr, from, nullptr)));
  CHECK_FALSE(res);
  res = true;
  REQUIRE_NOTHROW(
      res = llarp::test::run_on(
          actor, parser.ParseMessageBuffer(shortDict, nullptr, from, nullptr)));
  CHECK_FALSE(res);
  res = true;
  REQUIRE_NOTHROW(
      res = llarp::test::run_on(
          actor, parser.ParseMessageBuffer(listPayload, nullptr, from, nullptr)));
  CHECK_FALSE(res);
  res = true;
  REQUIRE_NOTHROW(
      res = llarp::test::run_on(
          actor, parser.ParseMessageBuffer(garbage, nullptr, from, nullptr)));
  CHECK_FALSE(res);

  actor.stop();
}

namespace
{
  struct RecordingRoutingHandler final : llarp::routing::IMessageHandler
  {
    int updateExitCalls = 0;
    int updateExitVerifyCalls = 0;
    llarp::PathID_t lastUpdatePath{};
    uint64_t lastUpdateSeq = 0;
    uint64_t lastUpdateTX = 0;
    uint64_t lastVerifySeq = 0;
    uint64_t lastVerifyTX = 0;

    llarp::runtime::Task<bool>
    HandleObtainExitMessage(const llarp::routing::ObtainExitMessage&, llarp::AbstractRouter*)
        override
    {
      co_return false;
    }

    llarp::runtime::Task<bool>
    HandleGrantExitMessage(const llarp::routing::GrantExitMessage&, llarp::AbstractRouter*) override
    {
      co_return false;
    }

    llarp::runtime::Task<bool>
    HandleRejectExitMessage(const llarp::routing::RejectExitMessage&, llarp::AbstractRouter*)
        override
    {
      co_return false;
    }

    llarp::runtime::Task<bool>
    HandleTransferTrafficMessage(
        llarp::routing::TransferTrafficMessage&, llarp::AbstractRouter*) override
    {
      co_return false;
    }

    llarp::runtime::Task<bool>
    HandleUpdateExitMessage(
        const llarp::routing::UpdateExitMessage& msg, llarp::AbstractRouter*) override
    {
      ++updateExitCalls;
      lastUpdatePath = msg.P;
      lastUpdateSeq = msg.S;
      lastUpdateTX = msg.T;
      co_return true;
    }

    llarp::runtime::Task<bool>
    HandleUpdateExitVerifyMessage(
        const llarp::routing::UpdateExitVerifyMessage& msg, llarp::AbstractRouter*) override
    {
      ++updateExitVerifyCalls;
      lastVerifySeq = msg.S;
      lastVerifyTX = msg.T;
      co_return true;
    }

    llarp::runtime::Task<bool>
    HandleCloseExitMessage(const llarp::routing::CloseExitMessage&, llarp::AbstractRouter*) override
    {
      co_return false;
    }

    llarp::runtime::Task<bool>
    HandleDataDiscardMessage(const llarp::routing::DataDiscardMessage&, llarp::AbstractRouter*)
        override
    {
      co_return false;
    }

    llarp::runtime::Task<bool>
    HandlePathTransferMessage(const llarp::routing::PathTransferMessage&, llarp::AbstractRouter*)
        override
    {
      co_return false;
    }

    llarp::runtime::Task<bool>
    HandleHiddenServiceFrame(llarp::service::ProtocolFrame&&) override
    {
      co_return false;
    }

    llarp::runtime::Task<bool>
    HandlePathConfirmMessage(const llarp::routing::PathConfirmMessage&, llarp::AbstractRouter*)
        override
    {
      co_return false;
    }

    llarp::runtime::Task<bool>
    HandlePathLatencyMessage(const llarp::routing::PathLatencyMessage&, llarp::AbstractRouter*)
        override
    {
      co_return false;
    }

    llarp::runtime::Task<bool>
    HandleDHTMessage(const llarp::dht::Message&, llarp::AbstractRouter*) override
    {
      co_return false;
    }
  };
}  // namespace

TEST_CASE(
    "InboundMessageParser dispatches U to UpdateExit and V to UpdateExitVerify", "[routing]")
{
  llarp::runtime::Actor actor;
  actor.start("test-msg-parser-v");

  llarp::routing::InboundMessageParser parser{};
  RecordingRoutingHandler handler{};
  const llarp::PathID_t from{};

  SECTION("UpdateExitMessage encodes A=U and dispatches to HandleUpdateExitMessage")
  {
    llarp::routing::UpdateExitMessage msg{};
    msg.P.Fill(0x42);
    msg.S = 11;
    msg.T = 22;
    msg.Z.Fill(0x55);

    std::array<byte_t, 512> raw{};
    std::span<byte_t> out{raw};
    llarp::serialize::Encode(out, msg);
    const auto encoded = llarp::span_consumed(std::span<byte_t>{raw}, out);

    REQUIRE(llarp::test::run_on(actor, parser.ParseMessageBuffer(encoded, &handler, from, nullptr)));
    REQUIRE(handler.updateExitCalls == 1);
    REQUIRE(handler.updateExitVerifyCalls == 0);
    CHECK(handler.lastUpdatePath == msg.P);
    CHECK(handler.lastUpdateSeq == 11);
    CHECK(handler.lastUpdateTX == 22);
    CHECK(llarp::bt_dict_consumer{encoded}.next_string().second == "U");
  }

  SECTION("UpdateExitVerifyMessage encodes A=V and dispatches to HandleUpdateExitVerifyMessage")
  {
    llarp::routing::UpdateExitVerifyMessage msg{};
    msg.S = 33;
    msg.T = 44;

    std::array<byte_t, 256> raw{};
    std::span<byte_t> out{raw};
    llarp::serialize::Encode(out, msg);
    const auto encoded = llarp::span_consumed(std::span<byte_t>{raw}, out);

    REQUIRE(llarp::test::run_on(actor, parser.ParseMessageBuffer(encoded, &handler, from, nullptr)));
    REQUIRE(handler.updateExitCalls == 0);
    REQUIRE(handler.updateExitVerifyCalls == 1);
    CHECK(handler.lastVerifySeq == 33);
    CHECK(handler.lastVerifyTX == 44);
    CHECK(llarp::bt_dict_consumer{encoded}.next_string().second == "V");
  }

  SECTION("Unknown A=X tag is rejected cleanly")
  {
    constexpr std::string_view unknown = "d1:A1:X1:Si1e1:Ti2e1:Vi0ee";
    const std::span<const byte_t> encoded{
        reinterpret_cast<const byte_t*>(unknown.data()), unknown.size()};

    REQUIRE_FALSE(
        llarp::test::run_on(actor, parser.ParseMessageBuffer(encoded, &handler, from, nullptr)));
    CHECK(handler.updateExitCalls == 0);
    CHECK(handler.updateExitVerifyCalls == 0);
  }

  actor.stop();
}
