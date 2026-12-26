#include <llarp/net/net_int.hpp>
#include <llarp/net/ip.hpp>
#include <llarp/net/ip_packet.hpp>
#include <llarp/net/ip_range.hpp>
#include <llarp/net/net.hpp>
#include <llarp/ev/ev.hpp>
#include <llarp/ev/udp_handle.hpp>
#include <llarp/encoding/hex.hpp>

#include <catch2/catch.hpp>

namespace
{
    template<typename T>
    bool IsBogon(T ip)
    {
       return llarp::net::Platform::Default_ptr()->IsBogon(ip);
    }
}


TEST_CASE("In6Addr")
{
  llarp::huint128_t ip;

  SECTION("From string")
  {
    REQUIRE(ip.FromString("fc00::1"));
  }

  SECTION("From string fail")
  {
    REQUIRE_FALSE(ip.FromString("10.1.1.1"));
  }
}

TEST_CASE("In6AddrToHUIntLoopback")
{
  llarp::huint128_t loopback = {0};
  REQUIRE(loopback.FromString("::1"));
  in6_addr addr = IN6ADDR_LOOPBACK_INIT;
  auto huint = llarp::net::In6ToHUInt(addr);
  REQUIRE(huint == loopback);
}

TEST_CASE("In6AddrToHUInt")
{
  llarp::huint128_t huint_parsed = {0};
  REQUIRE(huint_parsed.FromString("fd00::1"));
  in6_addr addr = {{{0xfd, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x01}}};
  auto huint = llarp::net::In6ToHUInt(addr);
  REQUIRE(huint == huint_parsed);
  huint_parsed.h++;
  REQUIRE(huint != huint_parsed);
}

TEST_CASE("Range")
{
  SECTION("Contains 8")
  {
    REQUIRE(
        llarp::IPRange::FromIPv4(10, 0, 0, 1, 8).Contains(llarp::net::ipaddr_ipv4_bits(10, 40, 11, 6)));
  }

  SECTION("Contains 24")
  {
    REQUIRE(llarp::IPRange::FromIPv4(10, 200, 0, 1, 24)
                .Contains(llarp::net::ipaddr_ipv4_bits(10, 200, 0, 253)));
  }

  SECTION("Contains fail")
  {
    REQUIRE(!llarp::IPRange::FromIPv4(192, 168, 0, 1, 24)
                 .Contains(llarp::net::ipaddr_ipv4_bits(10, 200, 0, 253)));
  }
  SECTION("Intersecting networks")
  {
      const auto range_16 = llarp::IPRange::FromIPv4(10,9,0,1, 16);
      const auto range_24a = llarp::IPRange::FromIPv4(10,9,0,1, 24);
      const auto range_24b = llarp::IPRange::FromIPv4(10,9,1,1, 24);
      const auto range_unrelated = llarp::IPRange::FromIPv4(1,9,1,1, 8);
      REQUIRE(range_16 * range_24a);
      REQUIRE(range_16 * range_24b);
      REQUIRE(not(range_24a * range_24b));
      REQUIRE(not(range_16 * range_unrelated));
  }
}

TEST_CASE("IPv4 netmask")
{
  REQUIRE(llarp::net::detail::netmask_ipv4_bits(8) == llarp::huint32_t{0xFF000000});
  REQUIRE(llarp::net::detail::netmask_ipv4_bits(24) == llarp::huint32_t{0xFFFFFF00});
}

TEST_CASE("Bogon")
{
  SECTION("Bogon_10_8")
  {
    REQUIRE(IsBogon(llarp::net::ipaddr_ipv4_bits(10, 40, 11, 6)));
  }

  SECTION("Bogon_192_168_16")
  {
    REQUIRE(IsBogon(llarp::net::ipaddr_ipv4_bits(192, 168, 1, 111)));
  }

  SECTION("Bogon_127_8")
  {
    REQUIRE(IsBogon(llarp::net::ipaddr_ipv4_bits(127, 0, 0, 1)));
  }

  SECTION("Bogon_0_8")
  {
    REQUIRE(IsBogon(llarp::net::ipaddr_ipv4_bits(0, 0, 0, 0)));
  }

  SECTION("Non-bogon")
  {
    REQUIRE_FALSE(IsBogon(llarp::net::ipaddr_ipv4_bits(1, 1, 1, 1)));
    REQUIRE_FALSE(IsBogon(llarp::net::ipaddr_ipv4_bits(8, 8, 6, 6)));
    REQUIRE_FALSE(IsBogon(llarp::net::ipaddr_ipv4_bits(141, 55, 12, 99)));
    REQUIRE_FALSE(IsBogon(llarp::net::ipaddr_ipv4_bits(79, 12, 3, 4)));
  }

  SECTION("Bogon_IPv6_link_local")
  {
    llarp::huint128_t linkLocal{};
    REQUIRE(linkLocal.FromString("fe80::1"));
    REQUIRE(llarp::net::Platform::Default_ptr()->IsBogonIP(llarp::net::ToNet(linkLocal)));

    llarp::huint128_t linkLocalEnd{};
    REQUIRE(linkLocalEnd.FromString("febf:ffff:ffff:ffff:ffff:ffff:ffff:ffff"));
    REQUIRE(llarp::net::Platform::Default_ptr()->IsBogonIP(llarp::net::ToNet(linkLocalEnd)));

    llarp::huint128_t afterLinkLocal{};
    REQUIRE(afterLinkLocal.FromString("fec0::1"));
    REQUIRE_FALSE(llarp::net::Platform::Default_ptr()->IsBogonIP(llarp::net::ToNet(afterLinkLocal)));
  }
}

TEST_CASE("uint128_t")
{
    SECTION("layout")
    {
        llarp::uint128_t i{0x0011223f44556677ULL, 0x8899aabbc3ddeeffULL};
        REQUIRE(llarp::to_hex(std::string_view{reinterpret_cast<const char*>(&i), sizeof(i)}) ==
#ifdef __BIG_ENDIAN__
                "0011223f445566778899aabbc3ddeeff"
#else
                "ffeeddc3bbaa9988776655443f221100"
#endif
               );
    }
    SECTION("ntoh")
    {
        llarp::uint128_t i{0x0011223f44556677ULL, 0x8899aabbc3ddeeffULL};
        auto be = ntoh128(i);
        REQUIRE(be == llarp::uint128_t{0xffeeddc3bbaa9988ULL, 0x776655443f221100ULL});
    }
    SECTION("hton")
    {
        llarp::uint128_t i{0x0011223f44556677ULL, 0x8899aabbc3ddeeffULL};
        auto be = ntoh128(i);
        REQUIRE(be == llarp::uint128_t{0xffeeddc3bbaa9988ULL, 0x776655443f221100ULL});
    }
}

TEST_CASE("IPPacket bounds and memory safety", "[net][ip_packet]")
{
  SECTION("Undersized IPv6 packet is rejected")
  {
    std::array<byte_t, 24> raw{};
    raw[0] = 0x60;  // IPv6 version nibble, but only 24 bytes (< 40)
    llarp::net::IPPacket pkt{std::span<const byte_t>{raw}};
    CHECK(pkt.empty());
    CHECK_FALSE(pkt.IsV6());
    CHECK_FALSE(pkt.SrcPort().has_value());
    CHECK_FALSE(pkt.DstPort().has_value());
  }

  SECTION("IPv6 SrcPort and DstPort use 40-byte header offset even when first byte has ihl==15")
  {
    std::array<byte_t, 44> raw{};
    raw[0] = 0x6f;  // version 6, lower nibble 0xf (would be ihl=15 -> 60B if treated as IPv4!)
    raw[6] = static_cast<byte_t>(llarp::net::IPProtocol::UDP);  // IPv6 next header = UDP
    // SrcPort = 0x1234, DstPort = 0x5678 at offset 40..43
    raw[40] = 0x12;
    raw[41] = 0x34;
    raw[42] = 0x56;
    raw[43] = 0x78;
    llarp::net::IPPacket pkt{std::span<const byte_t>{raw}};
    REQUIRE(pkt.IsV6());
    auto sp = pkt.SrcPort();
    auto dp = pkt.DstPort();
    REQUIRE(sp.has_value());
    REQUIRE(dp.has_value());
    CHECK(llarp::net::ToHost(*sp).h == 0x1234);
    CHECK(llarp::net::ToHost(*dp).h == 0x5678);
  }

  SECTION("UpdateIPv6Address handles truncated extension headers without OOB read")
  {
    // Hop-by-hop (0) with only 1 byte of payload after 40-byte IPv6 header
    std::array<byte_t, 41> hbh{};
    hbh[0] = 0x60;
    hbh[6] = 0;  // Hop-by-Hop Options
    llarp::net::IPPacket pkt1{std::span<const byte_t>{hbh}};
    REQUIRE(pkt1.IsV6());
    REQUIRE_NOTHROW(pkt1.UpdateIPv6Address({}, {}));

    // Fragment header (44) with only 2 bytes of payload after 40-byte IPv6 header
    std::array<byte_t, 42> frag{};
    frag[0] = 0x60;
    frag[6] = 44;  // Fragment Header
    llarp::net::IPPacket pkt2{std::span<const byte_t>{frag}};
    REQUIRE(pkt2.IsV6());
    REQUIRE_NOTHROW(pkt2.UpdateIPv6Address({}, {}));
  }

  SECTION("IPPacket::dst() on ICMP packet does not dereference nullopt")
  {
    std::array<byte_t, 28> raw{};
    raw[0] = 0x45;  // IPv4, ihl=5
    raw[9] = static_cast<byte_t>(llarp::net::IPProtocol::ICMP);
    llarp::net::IPPacket pkt{std::span<const byte_t>{raw}};
    REQUIRE(pkt.IsV4());
    CHECK_FALSE(pkt.DstPort().has_value());
    REQUIRE_NOTHROW(pkt.dst());
    CHECK(llarp::net::ToHost(pkt.dst().port()).h == 0);
  }

  SECTION("MakeICMPUnreachable rejects short packet safely")
  {
    std::array<byte_t, 24> raw{};
    raw[0] = 0x45;  // IPv4, ihl=5 (20B), needs 28B for IP header + 8B payload
    raw[9] = static_cast<byte_t>(llarp::net::IPProtocol::UDP);
    llarp::net::IPPacket pkt{std::span<const byte_t>{raw}};
    REQUIRE(pkt.IsV4());
    CHECK_FALSE(pkt.MakeICMPUnreachable().has_value());
  }
}

TEST_CASE("EventLoop UDPHandle lifecycle does not throw or deadlock", "[ev]")
{
  auto loop = llarp::EventLoop::create(1, 64);
  REQUIRE(loop != nullptr);
  std::shared_ptr<llarp::UDPHandle> udp;
  REQUIRE_NOTHROW(udp = loop->make_udp());
  REQUIRE(udp != nullptr);
  // Destroying UDPHandle without explicit close() must not deadlock.
  udp.reset();
}
