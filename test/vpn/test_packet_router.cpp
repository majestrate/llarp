#include <llarp/net/ip_packet.hpp>
#include <llarp/vpn/egres_packet_router.hpp>
#include <llarp/vpn/packet_router.hpp>
#include <llarp/vpn/platform.hpp>

#include <catch2/catch.hpp>

#include <array>
#include <atomic>
#include <poll.h>
#include <thread>
#include <vector>

namespace
{
  struct TestRouteManager final : public llarp::vpn::IRouteManager
  {
    void
    AddRoute(llarp::net::ipaddr_t, llarp::net::ipaddr_t) override
    {}

    void
    DelRoute(llarp::net::ipaddr_t, llarp::net::ipaddr_t) override
    {}

    void
    AddDefaultRouteViaInterface(llarp::vpn::NetworkInterface&) override
    {}

    void
    DelDefaultRouteViaInterface(llarp::vpn::NetworkInterface&) override
    {}

    void
    AddRouteViaInterface(llarp::vpn::NetworkInterface&, llarp::IPRange) override
    {}

    void
    DelRouteViaInterface(llarp::vpn::NetworkInterface&, llarp::IPRange) override
    {}

    std::vector<llarp::net::ipaddr_t>
    GetGatewaysNotOnInterface(llarp::vpn::NetworkInterface&) override
    {
      return {};
    }
  };

  struct TestVPNPlatform final : public llarp::vpn::Platform
  {
    TestRouteManager routes;

    std::shared_ptr<llarp::vpn::NetworkInterface>
    ObtainInterface(llarp::vpn::InterfaceInfo, llarp::AbstractRouter*) override
    {
      return nullptr;
    }

    llarp::vpn::IRouteManager&
    RouteManager() override
    {
      return routes;
    }
  };
}  // namespace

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

TEST_CASE("DummyInterface Stop closes fds idempotently and unblocks WaitStop", "[vpn]")
{
  TestVPNPlatform plat;
  llarp::vpn::InterfaceInfo info{};
  info.addrs.emplace_back(llarp::IPRange::FromIPv4(10, 50, 0, 1, 24), AF_INET);
  auto netif = plat.CreateDummyInterface(std::move(info));
  REQUIRE(netif != nullptr);
  CHECK(netif->PollFD() >= 0);

  std::atomic<bool> stop_signaled{false};
  auto waiter = [](std::shared_ptr<llarp::vpn::NetworkInterface> io,
                   std::atomic<bool>& flag) -> llarp::runtime::Task<void> {
    co_await io->WaitStop();
    flag.store(true, std::memory_order_release);
  }(netif, stop_signaled);
  waiter.handle().resume();
  CHECK_FALSE(stop_signaled.load(std::memory_order_acquire));

  netif->Stop();
  CHECK(netif->PollFD() == -1);
  CHECK(stop_signaled.load(std::memory_order_acquire));

  // Second Stop() must be a safe no-op and must not close stdin (fd 0).
  REQUIRE_NOTHROW(netif->Stop());
  CHECK(netif->PollFD() == -1);

  std::array<byte_t, 28> raw{};
  raw[0] = 0x45;
  raw[9] = static_cast<byte_t>(llarp::net::IPProtocol::ICMP);
  raw[16] = 10;
  raw[17] = 50;
  raw[18] = 0;
  raw[19] = 1;
  raw[20] = 8;
  llarp::net::IPPacket ping{std::span<const byte_t>{raw}};
  CHECK_FALSE(netif->WritePacket(std::move(ping)));
}

TEST_CASE("DummyInterface WritePacket rejects truncated ICMP without throwing", "[vpn]")
{
  TestVPNPlatform plat;
  llarp::vpn::InterfaceInfo info{};
  info.addrs.emplace_back(llarp::IPRange::FromIPv4(10, 50, 0, 1, 24), AF_INET);
  info.addrs.emplace_back(llarp::IPRange{"fd00:50::1/64"}, AF_INET6);
  auto netif = plat.CreateDummyInterface(std::move(info));
  REQUIRE(netif != nullptr);

  const auto make_v4_icmp = [](size_t total_len) {
    std::vector<byte_t> raw(total_len, 0);
    raw[0] = 0x45;
    raw[9] = static_cast<byte_t>(llarp::net::IPProtocol::ICMP);
    raw[12] = 10;
    raw[13] = 50;
    raw[14] = 0;
    raw[15] = 2;
    raw[16] = 10;
    raw[17] = 50;
    raw[18] = 0;
    raw[19] = 1;
    if (total_len > 20)
      raw[20] = 8;
    return llarp::net::IPPacket{std::span<const byte_t>{raw}};
  };

  const auto make_v6_icmp = [](size_t total_len) {
    std::vector<byte_t> raw(total_len, 0);
    raw[0] = 0x60;
    raw[6] = static_cast<byte_t>(llarp::net::IPProtocol::ICMP6);
    raw[8] = 0xfd;
    raw[11] = 0x50;
    raw[23] = 0x02;
    raw[24] = 0xfd;
    raw[27] = 0x50;
    raw[39] = 0x01;
    if (total_len > 40)
      raw[40] = 128;
    return llarp::net::IPPacket{std::span<const byte_t>{raw}};
  };

  for (size_t sz : {size_t{20}, size_t{23}})
  {
    bool ok = true;
    REQUIRE_NOTHROW(ok = netif->WritePacket(make_v4_icmp(sz)));
    CHECK_FALSE(ok);
  }
  for (size_t sz : {size_t{40}, size_t{43}})
  {
    bool ok = true;
    REQUIRE_NOTHROW(ok = netif->WritePacket(make_v6_icmp(sz)));
    CHECK_FALSE(ok);
  }

  // Valid ICMPv4 echo request still gets a reply.
  REQUIRE(netif->WritePacket(make_v4_icmp(28)));
  auto reply4 = netif->ReadNextPacket();
  REQUIRE(reply4.IsV4());
  CHECK(reply4.icmp_type() == 0);

  // Valid ICMPv6 echo request still gets a reply.
  REQUIRE(netif->WritePacket(make_v6_icmp(48)));
  auto reply6 = netif->ReadNextPacket();
  REQUIRE(reply6.IsV6());
  CHECK(reply6.icmp_type() == 129);

  netif->Stop();
}

TEST_CASE(
    "DummyInterface concurrent WritePacket and ReadNextPacket deliver all replies without empty "
    "reads",
    "[vpn]")
{
  TestVPNPlatform plat;
  llarp::vpn::InterfaceInfo info{};
  info.ifname = "dummy-conc";
  info.addrs.emplace_back(llarp::IPRange::FromIPv4(10, 88, 0, 1, 24), AF_INET);

  auto netif = plat.CreateDummyInterface(std::move(info));
  REQUIRE(netif != nullptr);
  REQUIRE(netif->PollFD() >= 0);

  auto make_v4_icmp = []() {
    std::vector<byte_t> raw(28, 0);
    raw[0] = 0x45;
    raw[2] = 0;
    raw[3] = 28;
    raw[9] = static_cast<byte_t>(llarp::net::IPProtocol::ICMP);
    raw[12] = 10;
    raw[13] = 88;
    raw[14] = 0;
    raw[15] = 2;
    raw[16] = 10;
    raw[17] = 88;
    raw[18] = 0;
    raw[19] = 1;
    raw[20] = 8;
    return llarp::net::IPPacket{std::span<const byte_t>{raw}};
  };

  constexpr int count = 32;
  std::atomic<int> received{0};
  std::atomic<int> emptyReads{0};
  std::thread reader([&]() {
    while (received.load(std::memory_order_relaxed) < count)
    {
      pollfd pfd{.fd = netif->PollFD(), .events = POLLIN, .revents = 0};
      const int rc = ::poll(&pfd, 1, 2000);
      if (rc <= 0)
        break;
      auto pkt = netif->ReadNextPacket();
      if (pkt.empty())
        emptyReads.fetch_add(1, std::memory_order_relaxed);
      else
        received.fetch_add(1, std::memory_order_relaxed);
    }
  });

  for (int i = 0; i < count; ++i)
    REQUIRE(netif->WritePacket(make_v4_icmp()));

  reader.join();
  CHECK(received.load(std::memory_order_relaxed) == count);
  CHECK(emptyReads.load(std::memory_order_relaxed) == 0);

  netif->Stop();
  CHECK(netif->PollFD() == -1);
}
