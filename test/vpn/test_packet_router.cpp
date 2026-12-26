#include <llarp/net/ip_packet.hpp>
#include <llarp/vpn/egres_packet_router.hpp>
#include <llarp/vpn/packet_router.hpp>

#include <catch2/catch.hpp>

#include <array>

TEST_CASE("PacketRouter dispatches IPv6 UDP DNS to the local handler", "[vpn]")
{
  int dns_hits = 0;
  int base_hits = 0;
  llarp::vpn::PacketRouter router{[&](llarp::net::IPPacket) { ++base_hits; }};
  router.AddUDPHandler(llarp::huint16_t{53}, [&](llarp::net::IPPacket) { ++dns_hits; });

  std::array<byte_t, 48> raw{};
  raw[0] = 0x60;
  raw[6] = static_cast<byte_t>(llarp::net::IPProtocol::UDP);
  raw[9] = 0x00;  // IPv4 protocol offset must not decide IPv6 dispatch
  raw[42] = 0x00;
  raw[43] = 0x35;
  llarp::net::IPPacket pkt{std::span<const byte_t>{raw}};
  REQUIRE(pkt.IsV6());
  router.HandleIPPacket(std::move(pkt));

  CHECK(dns_hits == 1);
  CHECK(base_hits == 0);
}

TEST_CASE("EgresPacketRouter dispatches IPv6 UDP DNS to the local handler", "[vpn]")
{
  int dns_hits = 0;
  int base_hits = 0;
  llarp::vpn::EgresPacketRouter router{
      [&](llarp::vpn::AddressVariant_t, llarp::net::IPPacket) { ++base_hits; }};
  router.AddUDPHandler(
      llarp::huint16_t{53},
      [&](llarp::vpn::AddressVariant_t, llarp::net::IPPacket) { ++dns_hits; });

  std::array<byte_t, 48> raw{};
  raw[0] = 0x60;
  raw[6] = static_cast<byte_t>(llarp::net::IPProtocol::UDP);
  raw[9] = 0x00;
  raw[42] = 0x00;
  raw[43] = 0x35;
  llarp::net::IPPacket pkt{std::span<const byte_t>{raw}};
  REQUIRE(pkt.IsV6());
  router.HandleIPPacketFrom(llarp::vpn::AddressVariant_t{}, std::move(pkt));

  CHECK(dns_hits == 1);
  CHECK(base_hits == 0);
}
