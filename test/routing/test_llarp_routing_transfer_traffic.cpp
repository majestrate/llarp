#include <llarp/routing/path_transfer_message.hpp>
#include <llarp/routing/transfer_traffic_message.hpp>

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
    REQUIRE(msg.T.total_size() == msg.T.llarp::routing::IMessage::total_size());
    REQUIRE(msg.total_size() == msg.llarp::routing::IMessage::total_size());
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
    REQUIRE(msg.T.total_size() == msg.T.llarp::routing::IMessage::total_size());
    REQUIRE(msg.total_size() == msg.llarp::routing::IMessage::total_size());
  }
}
