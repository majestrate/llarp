#include <llarp/net/net_int.hpp>
#include <llarp/net/ip.hpp>
#include <llarp/net/ip_packet.hpp>
#include <llarp/net/ip_range.hpp>
#include <llarp/net/net.hpp>
#include <llarp/net/traffic_policy.hpp>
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
}

TEST_CASE("uint128_t")
{
    SECTION("layout")
    {
        llarp::uint128_t i{0x0011223f44556677ULL, 0x8899aabbc3ddeeffULL};
        REQUIRE(
            llarp::to_hex(std::span<const byte_t>{reinterpret_cast<const byte_t*>(&i), sizeof(i)})
            ==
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

  SECTION("IPv4 ECN extraction and MarkECNCE update checksum identically to ipchksum")
  {
    const auto make_v4 = [](uint8_t tos) {
      std::array<byte_t, 40> raw{};
      raw[0] = 0x45;  // IPv4, IHL=5 (20 bytes)
      raw[1] = tos;
      raw[2] = 0x00;
      raw[3] = 40;
      raw[4] = 0x12;
      raw[5] = 0x34;
      raw[8] = 64;
      raw[9] = static_cast<byte_t>(llarp::net::IPProtocol::TCP);
      raw[12] = 10;
      raw[15] = 1;
      raw[16] = 10;
      raw[19] = 2;
      const uint16_t sum = llarp::net::ipchksum(raw.data(), 20);
      std::memcpy(raw.data() + 10, &sum, sizeof(sum));
      return llarp::net::IPPacket{std::span<const byte_t>{raw}};
    };

    // Not-ECT must not be marked.
    auto notEct = make_v4(0x28);  // DSCP=10, ECN=0b00
    CHECK(notEct.ECN() == 0x00);
    CHECK(llarp::net::ExtractPacketECN(notEct.ConstBuffer()) == 0x00);
    CHECK_FALSE(notEct.MarkECNCE());
    CHECK(notEct.ECN() == 0x00);

    // ECT(0), ECT(1), and CE across diverse DSCP values must mark CE while preserving DSCP and
    // maintaining an exact RFC 791 header checksum.
    for (uint8_t dscp : {uint8_t{0x00}, uint8_t{0x28}, uint8_t{0xB8}, uint8_t{0xFC}})
    {
      for (uint8_t ecn : {uint8_t{0x01}, uint8_t{0x02}, uint8_t{0x03}})
      {
        auto pkt = make_v4(static_cast<uint8_t>(dscp | ecn));
        REQUIRE(pkt.ECN() == ecn);
        REQUIRE(pkt.MarkECNCE());
        CHECK(pkt.ECN() == 0x03);
        CHECK((static_cast<unsigned>(pkt.data()[1]) & 0xFCU) == dscp);
        // Verify incremental checksum matches full ipchksum recomputation bit-for-bit.
        uint16_t actual_check = 0;
        std::memcpy(&actual_check, pkt.data() + 10, sizeof(actual_check));
        std::vector<byte_t> copy{pkt.data(), pkt.data() + 20};
        copy[10] = 0;
        copy[11] = 0;
        const uint16_t expected_check = llarp::net::ipchksum(copy.data(), 20);
        CHECK(actual_check == expected_check);
      }
    }
  }

  SECTION("IPv6 ECN extraction and MarkECNCE preserve DSCP and Flow Label")
  {
    const auto make_v6 = [](uint8_t trafficClass, uint32_t flowLabel) {
      std::array<byte_t, 60> raw{};
      const uint32_t vtc = (6U << 28U) | (static_cast<uint32_t>(trafficClass) << 20U)
          | (flowLabel & 0x000FFFFFU);
      raw[0] = static_cast<byte_t>((vtc >> 24U) & 0xFFU);
      raw[1] = static_cast<byte_t>((vtc >> 16U) & 0xFFU);
      raw[2] = static_cast<byte_t>((vtc >> 8U) & 0xFFU);
      raw[3] = static_cast<byte_t>(vtc & 0xFFU);
      raw[5] = 20;  // payload length
      raw[6] = static_cast<byte_t>(llarp::net::IPProtocol::TCP);
      raw[7] = 64;
      return llarp::net::IPPacket{std::span<const byte_t>{raw}};
    };

    auto notEct = make_v6(0xA4, 0xABCDE);  // DSCP=0x29, ECN=0b00
    CHECK(notEct.ECN() == 0x00);
    CHECK_FALSE(notEct.MarkECNCE());
    CHECK(notEct.ECN() == 0x00);

    for (uint8_t ecn : {uint8_t{0x01}, uint8_t{0x02}, uint8_t{0x03}})
    {
      auto pkt = make_v6(static_cast<uint8_t>(0xA4U | static_cast<unsigned>(ecn)), 0x5A3C1);
      REQUIRE(pkt.ECN() == ecn);
      REQUIRE(pkt.MarkECNCE());
      CHECK(pkt.ECN() == 0x03);
      // DSCP (top 6 bits of traffic class) and 20-bit flow label must remain untouched.
      const auto tc = static_cast<uint8_t>(
          ((static_cast<unsigned>(pkt.data()[0]) & 0x0FU) << 4U)
          | ((static_cast<unsigned>(pkt.data()[1]) & 0xF0U) >> 4U));
      CHECK((tc & 0xFCU) == 0xA4U);
      const uint32_t flow = (static_cast<uint32_t>(pkt.data()[1] & 0x0FU) << 16U)
          | (static_cast<uint32_t>(pkt.data()[2]) << 8U) | static_cast<uint32_t>(pkt.data()[3]);
      CHECK(flow == 0x5A3C1U);
    }
  }

  SECTION("ApplyTunnelECN marks ECN-capable packets on CE and drops Not-ECT packets on CE")
  {
    const auto make_v4 = [](uint8_t ecn) {
      std::array<byte_t, 40> raw{};
      raw[0] = 0x45;
      raw[1] = static_cast<byte_t>(0x28U | static_cast<unsigned>(ecn));
      raw[3] = 40;
      raw[8] = 64;
      raw[9] = static_cast<byte_t>(llarp::net::IPProtocol::TCP);
      const uint16_t sum = llarp::net::ipchksum(raw.data(), 20);
      std::memcpy(raw.data() + 10, &sum, sizeof(sum));
      return llarp::net::IPPacket{std::span<const byte_t>{raw}};
    };

    // Unmarked outer frame leaves every inner ECN codepoint untouched (including Not-ECT).
    for (uint8_t inner : {uint8_t{0x00}, uint8_t{0x01}, uint8_t{0x02}, uint8_t{0x03}})
    {
      auto p = make_v4(inner);
      CHECK(p.ApplyTunnelECN(false));
      CHECK(p.ECN() == inner);
    }

    // Outer CE drops Not-ECT inner packets so non-ECN flows still back off via packet loss.
    auto p00 = make_v4(0x00);
    CHECK_FALSE(p00.ApplyTunnelECN(true));

    // Outer CE marks ECT(0), ECT(1), and CE inner packets as CE.
    for (uint8_t inner : {uint8_t{0x01}, uint8_t{0x02}, uint8_t{0x03}})
    {
      auto p = make_v4(inner);
      CHECK(p.ApplyTunnelECN(true));
      CHECK(p.ECN() == 0x03);
    }

    // ExtractPacketECN rejects empty, truncated, and non-IPv4/IPv6 buffers safely.
    CHECK(llarp::net::ExtractPacketECN({}) == 0);
    std::array<byte_t, 12> truncV4{};
    truncV4[0] = 0x45;
    truncV4[1] = 0x03;
    CHECK(llarp::net::ExtractPacketECN(truncV4) == 0);
    std::array<byte_t, 20> truncV6{};
    truncV6[0] = 0x60;
    truncV6[1] = 0x30;
    CHECK(llarp::net::ExtractPacketECN(truncV6) == 0);
    std::array<byte_t, 40> badVer{};
    badVer[0] = 0x50;
    badVer[1] = 0x03;
    CHECK(llarp::net::ExtractPacketECN(badVer) == 0);
  }
}

TEST_CASE("ProtocolInfo and TrafficPolicy match IPv4/IPv6 protocols, ports, and ranges",
          "[net][policy]")
{
  // ProtocolInfo parsing
  const llarp::net::ProtocolInfo tcp443{"tcp/443"};
  CHECK(tcp443.protocol == llarp::net::IPProtocol::TCP);
  REQUIRE(tcp443.port.has_value());
  CHECK(llarp::net::ToHost(*tcp443.port) == llarp::huint16_t{443});

  const llarp::net::ProtocolInfo any_udp{"udp"};
  CHECK(any_udp.protocol == llarp::net::IPProtocol::UDP);
  CHECK_FALSE(any_udp.port.has_value());

  CHECK_THROWS(llarp::net::ProtocolInfo{"notaproto/80"});
  CHECK_THROWS(llarp::net::ProtocolInfo{"tcp/0"});
  CHECK_THROWS(llarp::net::ProtocolInfo{"tcp/-1"});

  // Helper to build a minimal valid IPv4 TCP/UDP packet to 1.2.3.4:dst_port.
  auto make_v4_pkt = [](llarp::net::IPProtocol proto, uint16_t dst_port, uint8_t d0, uint8_t d1,
                        uint8_t d2, uint8_t d3) {
    std::array<byte_t, 40> raw{};
    raw[0] = 0x45;
    raw[3] = 40;
    raw[8] = 64;
    raw[9] = static_cast<byte_t>(proto);
    raw[12] = 10;
    raw[13] = 0;
    raw[14] = 0;
    raw[15] = 1;
    raw[16] = d0;
    raw[17] = d1;
    raw[18] = d2;
    raw[19] = d3;
    // TCP/UDP dst port at offset 22..23 (network byte order)
    raw[22] = static_cast<byte_t>((dst_port >> 8) & 0xffu);
    raw[23] = static_cast<byte_t>(dst_port & 0xffu);
    return llarp::net::IPPacket{std::span<const byte_t>{raw}};
  };

  const auto https_pkt = make_v4_pkt(llarp::net::IPProtocol::TCP, 443, 1, 2, 3, 4);
  const auto http_pkt = make_v4_pkt(llarp::net::IPProtocol::TCP, 80, 1, 2, 3, 4);
  const auto dns_pkt = make_v4_pkt(llarp::net::IPProtocol::UDP, 53, 8, 8, 8, 8);

  CHECK(tcp443.MatchesPacket(https_pkt));
  CHECK_FALSE(tcp443.MatchesPacket(http_pkt));
  CHECK_FALSE(tcp443.MatchesPacket(dns_pkt));
  CHECK(any_udp.MatchesPacket(dns_pkt));
  CHECK_FALSE(any_udp.MatchesPacket(https_pkt));

  // Empty TrafficPolicy allows all traffic.
  llarp::net::TrafficPolicy policy;
  CHECK(policy.AllowsTraffic(https_pkt));
  CHECK(policy.AllowsTraffic(http_pkt));

  // Restrict to tcp/443 or 8.8.8.0/24.
  policy.protocols.insert(tcp443);
  policy.ranges.insert(llarp::IPRange::FromIPv4(8, 8, 8, 0, 24));
  CHECK(policy.AllowsTraffic(https_pkt));
  CHECK(policy.AllowsTraffic(dns_pkt));
  CHECK_FALSE(policy.AllowsTraffic(http_pkt));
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

namespace
{
  uint16_t
  compute_ipv6_pseudo_checksum(
      const std::array<byte_t, 16>& src,
      const std::array<byte_t, 16>& dst,
      uint8_t next_proto,
      std::span<const byte_t> l4)
  {
    std::vector<byte_t> buf;
    buf.reserve(40 + l4.size());
    buf.insert(buf.end(), src.begin(), src.end());
    buf.insert(buf.end(), dst.begin(), dst.end());
    const uint32_t len = htonl(static_cast<uint32_t>(l4.size()));
    const auto* len_bytes = reinterpret_cast<const byte_t*>(&len);
    buf.insert(buf.end(), len_bytes, len_bytes + sizeof(len));
    buf.push_back(0);
    buf.push_back(0);
    buf.push_back(0);
    buf.push_back(next_proto);
    buf.insert(buf.end(), l4.begin(), l4.end());
    return llarp::net::ipchksum(buf.data(), buf.size());
  }
}  // namespace

TEST_CASE("IPPacket make_icmp_reply computes valid ICMPv6 checksum", "[net][ip_packet]")
{
  const std::array<byte_t, 16> src{
      0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x01};
  const std::array<byte_t, 16> dst{
      0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x02};

  // 40-byte IPv6 header + 13-byte ICMPv6 Echo Request (tests odd-length folding too).
  std::array<byte_t, 53> raw{};
  raw[0] = 0x60;
  raw[4] = 0x00;
  raw[5] = 13;
  raw[6] = static_cast<byte_t>(llarp::net::IPProtocol::ICMP6);
  raw[7] = 64;
  std::ranges::copy(src, raw.begin() + 8);
  std::ranges::copy(dst, raw.begin() + 24);
  raw[40] = 128;  // Echo Request
  raw[41] = 0;
  raw[44] = 0x12;
  raw[45] = 0x34;
  raw[46] = 0x00;
  raw[47] = 0x01;
  raw[48] = 'h';
  raw[49] = 'e';
  raw[50] = 'l';
  raw[51] = 'l';
  raw[52] = 'o';

  llarp::net::IPPacket req{std::span<const byte_t>{raw}};
  REQUIRE(req.IsV6());

  auto reply = llarp::net::IPPacket::make_icmp_reply(req);
  REQUIRE(reply.IsV6());
  CHECK(reply.icmp_type() == 129);
  CHECK(reply.icmp_code() == 0);
  CHECK(reply.srcv6() == req.dstv6());
  CHECK(reply.dstv6() == req.srcv6());

  // RFC 1071 / 4443 verification: checksum over pseudo-header + ICMPv6 message (with checksum
  // field populated) must equal 0.
  const auto l4 = std::span<const byte_t>{reply.data() + 40, reply.size() - 40};
  CHECK(
      compute_ipv6_pseudo_checksum(dst, src, static_cast<uint8_t>(llarp::net::IPProtocol::ICMP6), l4)
      == 0);

  // Also cross-check against independently computed checksum with checksum bytes zeroed.
  std::vector<byte_t> zeroed{l4.begin(), l4.end()};
  zeroed[2] = 0;
  zeroed[3] = 0;
  const uint16_t expected = compute_ipv6_pseudo_checksum(
      dst, src, static_cast<uint8_t>(llarp::net::IPProtocol::ICMP6), zeroed);
  CHECK(reply.icmp_checksum() == expected);
}

TEST_CASE("IPPacket UpdateIPv6Address masks fragment offset with 0xF8", "[net][ip_packet]")
{
  const std::array<byte_t, 16> old_src{
      0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x11};
  const std::array<byte_t, 16> old_dst{
      0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x22};
  const std::array<byte_t, 16> new_src{
      0xfd, 0x00, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x33};
  const std::array<byte_t, 16> new_dst{
      0xfd, 0x00, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x44};

  // 40B IPv6 header + 8B Fragment header + 20B TCP header = 68B.
  std::array<byte_t, 68> raw{};
  raw[0] = 0x60;
  raw[4] = 0x00;
  raw[5] = 28;
  raw[6] = 44;  // Fragment Header
  raw[7] = 64;
  std::ranges::copy(old_src, raw.begin() + 8);
  std::ranges::copy(old_dst, raw.begin() + 24);
  // Fragment header: Next Header = TCP (6), Fragment Offset = 0, Reserved bit 0x04 set, M = 1.
  raw[40] = static_cast<byte_t>(llarp::net::IPProtocol::TCP);
  raw[42] = 0x00;
  raw[43] = 0x05;
  // TCP header at offset 48..67
  raw[48] = 0x12;
  raw[49] = 0x34;
  raw[50] = 0x00;
  raw[51] = 0x50;
  raw[60] = 0x50;  // data offset = 5
  raw[61] = 0x02;  // SYN
  const uint16_t orig_sum = compute_ipv6_pseudo_checksum(
      old_src,
      old_dst,
      static_cast<uint8_t>(llarp::net::IPProtocol::TCP),
      std::span<const byte_t>{raw.data() + 48, 20});
  std::memcpy(raw.data() + 64, &orig_sum, sizeof(orig_sum));

  llarp::net::IPPacket pkt{std::span<const byte_t>{raw}};
  REQUIRE(pkt.IsV6());

  llarp::net::ipv6addr_t dst_addr{};
  llarp::net::ipv6addr_t src_addr{};
  std::memcpy(&src_addr.n, new_src.data(), 16);
  std::memcpy(&dst_addr.n, new_dst.data(), 16);
  pkt.UpdateIPv6Address(src_addr, dst_addr);

  // Reserved fragment bit 0x04 must NOT shift TCP checksum offset from 16 to 12.
  CHECK(pkt.data()[60] == 0x50);
  CHECK(pkt.data()[61] == 0x02);
  CHECK(
      compute_ipv6_pseudo_checksum(
          new_src,
          new_dst,
          static_cast<uint8_t>(llarp::net::IPProtocol::TCP),
          std::span<const byte_t>{pkt.data() + 48, 20})
      == 0);
}

TEST_CASE(
    "IPPacket make_udp builds valid IPv6 UDP packet with pseudo-header checksum",
    "[net][ip_packet]")
{
  const std::array<byte_t, 16> src_bytes{
      0xfd, 0x2e, 0x6c, 0x6f, 0x6b, 0x69, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x01};
  const std::array<byte_t, 16> dst_bytes{
      0xfd, 0x2e, 0x6c, 0x6f, 0x6b, 0x69, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x02};
  llarp::net::ipv6addr_t src_ip{};
  llarp::net::ipv6addr_t dst_ip{};
  std::memcpy(&src_ip.n, src_bytes.data(), 16);
  std::memcpy(&dst_ip.n, dst_bytes.data(), 16);

  const llarp::net::port_t src_port = llarp::net::ToNet(llarp::huint16_t{5300});
  const llarp::net::port_t dst_port = llarp::net::ToNet(llarp::huint16_t{53});
  const std::array<byte_t, 5> body{'d', 'n', 's', 'v', '6'};

  auto pkt = llarp::net::IPPacket::make_udp(src_ip, src_port, dst_ip, dst_port, body);
  REQUIRE(pkt.IsV6());
  REQUIRE(pkt.size() == 40 + 8 + body.size());
  CHECK(pkt.protocol() == static_cast<byte_t>(llarp::net::IPProtocol::UDP));
  CHECK(pkt.srcv6() == src_ip);
  CHECK(pkt.dstv6() == dst_ip);
  CHECK(pkt.SrcPort() == src_port);
  CHECK(pkt.DstPort() == dst_port);

  uint16_t ip_payload_len = 0;
  std::memcpy(&ip_payload_len, pkt.data() + 4, sizeof(ip_payload_len));
  CHECK(ntohs(ip_payload_len) == 8 + body.size());
  uint16_t udp_len = 0;
  std::memcpy(&udp_len, pkt.data() + 44, sizeof(udp_len));
  CHECK(ntohs(udp_len) == 8 + body.size());
  CHECK(std::ranges::equal(body, std::span<const byte_t>{pkt.data() + 48, body.size()}));

  uint16_t udp_sum = 0;
  std::memcpy(&udp_sum, pkt.data() + 46, sizeof(udp_sum));
  CHECK(udp_sum != 0);
  CHECK(
      compute_ipv6_pseudo_checksum(
          src_bytes,
          dst_bytes,
          static_cast<uint8_t>(llarp::net::IPProtocol::UDP),
          std::span<const byte_t>{pkt.data() + 40, 8 + body.size()})
      == 0);

  // Mismatched families and oversized UDP payloads must still return an empty packet.
  const llarp::net::ipv4addr_t v4 = llarp::net::ipaddr_ipv4_bits(10, 0, 0, 1);
  CHECK(llarp::net::IPPacket::make_udp(v4, src_port, dst_ip, dst_port, body).empty());
  const std::vector<byte_t> huge(65536, 0xaa);
  CHECK(llarp::net::IPPacket::make_udp(src_ip, src_port, dst_ip, dst_port, huge).empty());
}
