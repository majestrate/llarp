#include <actor_test_util.hpp>
#include <test_router_harness.hpp>

#include <llarp/config/config.hpp>
#include <llarp/dns/dns.hpp>
#include <llarp/dns/message.hpp>
#include <llarp/dns/server.hpp>
#include <llarp/exit/context.hpp>
#include <llarp/exit/session.hpp>
#include <llarp/handlers/exit.hpp>
#include <llarp/handlers/tun.hpp>
#include <llarp/net/ip_packet.hpp>
#include <llarp/path/transit_hop.hpp>
#include <llarp/router/route_poker.hpp>
#include <llarp/routing/transfer_traffic_message.hpp>
#include <llarp/service/endpoint_sessions.hpp>
#include <llarp/service/identity.hpp>
#include <llarp/vpn/platform.hpp>

#include <catch2/catch.hpp>

#include <algorithm>
#include <array>
#include <atomic>
#include <chrono>
#include <condition_variable>
#include <functional>
#include <future>
#include <memory>
#include <mutex>
#include <optional>
#include <type_traits>
#include <utility>
#include <vector>

namespace
{
  struct NullRouteManager final : public llarp::vpn::IRouteManager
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

  struct RecordingNetIf final : public llarp::vpn::NetworkInterface
  {
    std::mutex mtx;
    std::condition_variable cv;
    std::vector<llarp::net::IPPacket> written;
    std::vector<bool> wrote_on_ep_actor;
    std::vector<bool> wrote_on_logic_actor;
    llarp::runtime::Actor* ep_actor = nullptr;
    llarp::runtime::Actor* logic_actor = nullptr;
    std::atomic<bool> started{false};

    explicit RecordingNetIf(llarp::vpn::InterfaceInfo info)
        : llarp::vpn::NetworkInterface{std::move(info)}
    {}

    void
    Start() override
    {
      started.store(true, std::memory_order_release);
    }

    void
    Stop() override
    {
      started.store(false, std::memory_order_release);
      I_Packet_IO::Stop();
    }

    int
    PollFD() const override
    {
      return -1;
    }

    bool
    WritePacket(llarp::net::IPPacket pkt) override
    {
      std::scoped_lock lk{mtx};
      if (ep_actor)
        wrote_on_ep_actor.push_back(ep_actor->on_actor());
      if (logic_actor)
        wrote_on_logic_actor.push_back(logic_actor->on_actor());
      written.push_back(std::move(pkt));
      cv.notify_all();
      return true;
    }

    llarp::net::IPPacket
    ReadNextPacket() override
    {
      return {};
    }

    bool
    wait_for_packets(size_t count, std::chrono::milliseconds timeout = std::chrono::seconds{5})
    {
      std::unique_lock lk{mtx};
      return cv.wait_for(lk, timeout, [&] { return written.size() >= count; });
    }
  };

  struct RecordingVPNPlatform final : public llarp::vpn::Platform
  {
    NullRouteManager routes;
    std::shared_ptr<RecordingNetIf> last_netif;
    std::function<void(RecordingNetIf&)> on_create;

    std::shared_ptr<llarp::vpn::NetworkInterface>
    ObtainInterface(llarp::vpn::InterfaceInfo info, llarp::AbstractRouter*) override
    {
      last_netif = std::make_shared<RecordingNetIf>(std::move(info));
      if (on_create)
        on_create(*last_netif);
      return last_netif;
    }

    llarp::vpn::IRouteManager&
    RouteManager() override
    {
      return routes;
    }
  };

  struct ScriptedTicker final : public llarp::EventLoopTicker
  {
    std::mutex mtx;
    bool armed = false;
    std::coroutine_handle<> waiter{};
    std::atomic<bool> stopped{false};

    llarp::runtime::Task<bool>
    Wait() override
    {
      struct Awaiter
      {
        ScriptedTicker& self;

        bool
        await_ready() noexcept
        {
          std::scoped_lock lk{self.mtx};
          if (self.armed)
          {
            self.armed = false;
            return true;
          }
          return self.stopped.load(std::memory_order_acquire);
        }

        void
        await_suspend(std::coroutine_handle<> h) noexcept
        {
          std::scoped_lock lk{self.mtx};
          self.waiter = h;
        }

        bool
        await_resume() const noexcept
        {
          return not self.stopped.load(std::memory_order_acquire);
        }
      };

      co_return co_await Awaiter{*this};
    }

    void
    fire()
    {
      std::coroutine_handle<> h{};
      {
        std::scoped_lock lk{mtx};
        if (waiter)
          h = std::exchange(waiter, {});
        else
          armed = true;
      }
      if (h)
        h.resume();
    }

    void
    stop() override
    {
      stopped.store(true, std::memory_order_release);
      fire();
    }
  };

  struct ScriptedEventLoop final : public llarp::EventLoop
  {
    std::atomic<int64_t> now_ms{llarp::time_now_ms().count()};
    std::vector<llarp::net::IPPacket> packets_to_yield;
    std::shared_ptr<ScriptedTicker> ticker = std::make_shared<ScriptedTicker>();
    std::mutex pkt_mtx;
    std::coroutine_handle<> pkt_waiter{};
    bool delay_packet_yield = false;
    bool packets_released = false;
    std::atomic<bool> is_running{true};

    void
    release_packets()
    {
      std::coroutine_handle<> h{};
      {
        std::scoped_lock lk{pkt_mtx};
        packets_released = true;
        h = std::exchange(pkt_waiter, {});
      }
      if (h)
        h.resume();
    }

    void
    run() override
    {}

    bool
    running() const override
    {
      return is_running.load(std::memory_order_acquire);
    }

    llarp_time_t
    time_now() const override
    {
      return llarp_time_t{now_ms.load(std::memory_order_acquire)};
    }

    llarp::runtime::Task<void>
    schedule_soon() override
    {
      co_return;
    }

    llarp::runtime::Task<void>
    sleep(llarp_time_t, llarp::runtime::Actor& resume_on) override
    {
      co_await resume_on.defer();
    }

    std::shared_ptr<llarp::EventLoopPoller>
    add_poller(int) override
    {
      throw std::logic_error{"ScriptedEventLoop::add_poller not supported"};
    }

    llarp::runtime::AsyncGenerator<llarp::net::IPPacket>
    add_network_interface(std::shared_ptr<llarp::vpn::NetworkInterface>) override
    {
      if (delay_packet_yield)
      {
        struct Gate
        {
          ScriptedEventLoop& loop;

          bool
          await_ready() noexcept
          {
            std::scoped_lock lk{loop.pkt_mtx};
            return loop.packets_released;
          }

          void
          await_suspend(std::coroutine_handle<> h) noexcept
          {
            std::scoped_lock lk{loop.pkt_mtx};
            loop.pkt_waiter = h;
          }

          void
          await_resume() const noexcept
          {}
        };

        co_await Gate{*this};
      }
      auto batch = std::exchange(packets_to_yield, {});
      for (auto& pkt : batch)
        co_yield std::move(pkt);
    }

    std::shared_ptr<llarp::EventLoopTicker>
    make_ticker() override
    {
      return ticker;
    }

    void
    stop() override
    {
      is_running.store(false, std::memory_order_release);
      ticker->stop();
      release_packets();
    }

    std::shared_ptr<llarp::UDPHandle>
    make_udp() override
    {
      throw std::logic_error{"ScriptedEventLoop::make_udp not supported"};
    }

    std::shared_ptr<llarp::EventLoopWakeup>
    make_waker() override
    {
      return std::make_shared<llarp::test::FakeWakeup>();
    }

    std::shared_ptr<llarp::EventLoopRepeater>
    make_repeater() override
    {
      return std::make_shared<llarp::test::FakeRepeater>();
    }

    bool
    inEventLoop() const override
    {
      return true;
    }

    void
    wakeup() override
    {}

    llarp::runtime::Task<void>
    schedule_work() override
    {
      co_return;
    }

    llarp::runtime::Task<void>
    schedule_slow_work() override
    {
      co_return;
    }

    size_t
    num_worker_threads() const override
    {
      return 1;
    }

    llarp::TCPConnectionPool&
    connection_pool() override
    {
      throw std::logic_error{"ScriptedEventLoop::connection_pool not supported"};
    }
  };

  struct NullPacketSource final : public llarp::dns::PacketSource_Base
  {
    bool
    WouldLoop(const llarp::SockAddr&, const llarp::SockAddr&) const override
    {
      return false;
    }

    llarp::runtime::Task<void>
    SendTo(const llarp::SockAddr&, const llarp::SockAddr&, std::span<const byte_t>) const override
    {
      co_return;
    }

    void
    Stop() override
    {}

    std::optional<llarp::SockAddr>
    BoundOn() const override
    {
      return std::nullopt;
    }
  };

  struct SentRecord
  {
    llarp::service::ConvoTag tag{};
    std::vector<byte_t> payload;
    llarp::service::ProtocolType proto{};
  };

  struct TestableTunEndpoint final : public llarp::handlers::TunEndpoint
  {
    std::mutex sent_mtx;
    std::vector<SentRecord> sent;
    bool intercept_sends = false;

    using llarp::handlers::TunEndpoint::TunEndpoint;

    void
    init_identity()
    {
      AttachEndpoint();
      m_Endpoint->LoadKeyFile();
    }

    llarp::service::ConvoMap&
    sessions_mut()
    {
      return m_Endpoint->SessionState().sessions;
    }

    bool
    has_snode_entry(const llarp::AlignedBuffer<32>& key) const
    {
      return m_AddrMap.snodes.find(key) != m_AddrMap.snodes.end();
    }

    bool
    SendToOrQueue(
        llarp::service::ConvoTag tag,
        std::span<const byte_t> payload,
        llarp::service::ProtocolType t) override
    {
      if (intercept_sends)
      {
        std::scoped_lock lk{sent_mtx};
        sent.push_back(SentRecord{tag, {payload.begin(), payload.end()}, t});
        return true;
      }
      return llarp::handlers::TunEndpoint::SendToOrQueue(tag, payload, t);
    }

    bool
    SendToOrQueue(
        llarp::service::ConvoTag tag,
        std::vector<byte_t>& payload,
        llarp::service::ProtocolType t) override
    {
      if (intercept_sends)
      {
        std::scoped_lock lk{sent_mtx};
        sent.push_back(SentRecord{tag, std::move(payload), t});
        return true;
      }
      return llarp::handlers::TunEndpoint::SendToOrQueue(tag, payload, t);
    }
  };

  struct CapturingTransitHop final : public llarp::path::TransitHop
  {
    std::mutex mtx;
    std::vector<llarp::service::ProtocolType> captured_protocols;

    using llarp::path::TransitHop::TransitHop;

    llarp::runtime::Task<bool>
    SendRoutingMessage(const llarp::routing::IMessage& msg, llarp::AbstractRouter*) override
    {
      if (const auto* ttm = dynamic_cast<const llarp::routing::TransferTrafficMessage*>(&msg))
      {
        std::scoped_lock lk{mtx};
        captured_protocols.push_back(ttm->protocol);
      }
      co_return true;
    }
  };

  llarp::net::ipv6addr_t
  make_v6(std::string_view text)
  {
    llarp::huint128_t ip{};
    REQUIRE(ip.FromString(std::string{text}));
    return llarp::net::ToNet(ip);
  }
}  // namespace

TEST_CASE(
    "TunEndpoint raw DNS fallback runs HandleGotUserPacket on own actor", "[handlers][tun]")
{
  llarp::test::TestRouter router;
  auto loop = std::make_shared<ScriptedEventLoop>();
  auto plat = std::make_shared<RecordingVPNPlatform>();
  router._loop = loop;
  router._vpnPlatform = plat;
  router.m_RoutePoker->Start(&router);

  // Build an IPv4 UDP:53 packet with a non-DNS payload to an unmapped destination so
  // MaybeHandlePacket returns false and HandleGotUserPacket triggers an ICMP unreachable reply.
  const llarp::net::ipv4addr_t src_ip = llarp::net::ipaddr_ipv4_bits(10, 99, 0, 1);
  const llarp::net::ipv4addr_t dst_ip = llarp::net::ipaddr_ipv4_bits(198, 51, 100, 1);
  const std::array<byte_t, 4> invalid_dns{0xde, 0xad, 0xbe, 0xef};
  loop->packets_to_yield.push_back(llarp::net::IPPacket::make_udp(
      src_ip,
      llarp::net::ToNet(llarp::huint16_t{44444}),
      dst_ip,
      llarp::net::ToNet(llarp::huint16_t{53}),
      invalid_dns));

  auto ep = std::make_shared<TestableTunEndpoint>(&router, &router.hiddenServiceContext());
  ep->init_identity();

  llarp::NetworkConfig net_conf{};
  net_conf.m_ifname = "llarp-ut-h10";
  net_conf.m_ifaddr = llarp::IPRange::FromIPv4(10, 99, 0, 1, 30);
  llarp::DnsConfig dns_conf{};
  dns_conf.m_raw_dns = true;
  dns_conf.m_bind.emplace_back("127.0.0.1:53");
  REQUIRE(ep->Configure(net_conf, dns_conf));

  ep->actor().start("test-tun-h10");
  plat->on_create = [&](RecordingNetIf& iface) {
    iface.ep_actor = &ep->actor();
    iface.logic_actor = &router.logicActor();
  };
  REQUIRE(ep->SetupTun());
  REQUIRE(plat->last_netif != nullptr);

  REQUIRE(plat->last_netif->wait_for_packets(1));
  {
    std::scoped_lock lk{plat->last_netif->mtx};
    REQUIRE_FALSE(plat->last_netif->wrote_on_ep_actor.empty());
    CHECK(plat->last_netif->wrote_on_ep_actor.front());
    CHECK_FALSE(plat->last_netif->wrote_on_logic_actor.front());
  }

  ep->Stop();
  ep->actor().stop();
  loop->stop();
}

TEST_CASE("TunDNS and TunReplySink hold weak_ptr and do not keep TunEndpoint alive", "[handlers][tun]")
{
  llarp::test::TestRouter router;
  auto loop = std::make_shared<ScriptedEventLoop>();
  auto plat = std::make_shared<RecordingVPNPlatform>();
  router._loop = loop;
  router._vpnPlatform = plat;
  router.m_RoutePoker->Start(&router);

  auto ep = std::make_shared<TestableTunEndpoint>(&router, &router.hiddenServiceContext());
  std::weak_ptr<TestableTunEndpoint> weak_ep = ep;
  ep->init_identity();

  llarp::NetworkConfig net_conf{};
  net_conf.m_ifname = "llarp-ut-h11";
  net_conf.m_ifaddr = llarp::IPRange::FromIPv4(10, 99, 3, 1, 30);
  net_conf.m_PathAlignmentTimeout = 50ms;
  llarp::DnsConfig dns_conf{};
  dns_conf.m_raw_dns = true;
  dns_conf.m_bind.emplace_back("127.0.0.1:53");
  REQUIRE(ep->Configure(net_conf, dns_conf));

  ep->actor().start("test-tun-h11");
  REQUIRE(ep->SetupTun());

  // TunDNS and TunReplySink must not hold a strong reference to TunEndpoint.
  auto dns = ep->DNS();
  REQUIRE(dns != nullptr);
  CHECK(weak_ep.use_count() == 1);

  // Dispatching MaybeHookDNS must also not leak a strong reference after completion.
  llarp::dns::MessageHeader hdr{};
  llarp::dns::Message query{hdr};
  llarp::dns::Question q{};
  q.qname = "example.loki.";
  q.qtype = llarp::dns::qTypeA;
  q.qclass = llarp::dns::qClassIN;
  query.questions.push_back(q);
  auto src = std::make_shared<NullPacketSource>();
  const bool hooked = llarp::test::run_on(
      ep->actor(),
      ep->MaybeHookDNS(src, query, llarp::SockAddr{"127.0.0.1:53"}, llarp::SockAddr{"127.0.0.1:4000"}));
  CHECK(hooked);
  llarp::test::wait_idle(ep->actor());

  ep->Stop();
  ep->actor().stop();
  ep.reset();

  // Even while `dns` (holding TunDNS and TunReplySink) stays alive, TunEndpoint must be destroyed.
  CHECK(weak_ep.expired());
  dns.reset();
  loop->stop();
}

TEST_CASE(
    "TunEndpoint handles IPv6 exit packets without TruncateV6 or src4to6Lan", "[handlers][tun]")
{
  llarp::test::TestRouter router;
  auto loop = std::make_shared<ScriptedEventLoop>();
  auto plat = std::make_shared<RecordingVPNPlatform>();
  router._loop = loop;
  router._vpnPlatform = plat;
  router.m_RoutePoker->Start(&router);

  auto ep = std::make_shared<TestableTunEndpoint>(&router, &router.hiddenServiceContext());
  ep->init_identity();
  ep->intercept_sends = true;

  llarp::NetworkConfig net_conf{};
  net_conf.m_ifname = "llarp-ut-m39";
  net_conf.m_ifaddr = llarp::IPRange::FromIPv4(10, 99, 1, 1, 30);
  net_conf.m_AllowExit = true;
  llarp::DnsConfig dns_conf{};
  REQUIRE(ep->Configure(net_conf, dns_conf));

  ep->actor().start("test-tun-m39");
  REQUIRE(ep->SetupTun());
  REQUIRE(plat->last_netif != nullptr);

  llarp::service::Identity remote_ident;
  remote_ident.RegenerateKeys();
  const llarp::service::Address remote_addr = remote_ident.pub.Addr();
  llarp::service::ConvoTag tag{};
  std::fill_n(tag.data(), tag.size(), byte_t{0x42});
  {
    llarp::service::Session sess{};
    sess.inbound = true;
    sess.remote = remote_ident.pub;
    ep->sessions_mut().emplace(tag, std::move(sess));
  }

  // Inbound Exit IPv6 packet must preserve pkt.srcv6() instead of calling src4to6Lan().
  const auto in_src = make_v6("2001:db8::11");
  const auto in_dst = make_v6("2001:db8::22");
  const std::array<byte_t, 4> payload{1, 2, 3, 4};
  auto inbound_v6 = llarp::net::IPPacket::make_udp(
      in_src,
      llarp::net::ToNet(llarp::huint16_t{1234}),
      in_dst,
      llarp::net::ToNet(llarp::huint16_t{5678}),
      payload);
  REQUIRE(inbound_v6.IsV6());
  REQUIRE(ep->HandleInboundPacket(
      tag, inbound_v6.ConstBuffer(), llarp::service::ProtocolType::Exit, 1));
  REQUIRE(plat->last_netif->wait_for_packets(1));
  {
    std::scoped_lock lk{plat->last_netif->mtx};
    REQUIRE_FALSE(plat->last_netif->written.empty());
    CHECK(plat->last_netif->written.back().srcv6() == in_src);
    CHECK(plat->last_netif->written.back().dstv6() == in_dst);
  }

  // Outbound IPv6 packet from m_OurIPv6 to a mapped IPv6 peer must NOT truncate dst and must use
  // ProtocolType::TrafficV6 rather than ProtocolType::Exit.
  const auto mapped_dst = make_v6("2001:db8::42");
  REQUIRE(ep->MapAddress(remote_addr, mapped_dst, false));
  const auto our_v6 = llarp::net::ipv6addr_t::from_host(
      llarp::uint128_t{0xfd2e'6c6f'6b69'0000, llarp::net::ToHost(llarp::net::TruncateV6(ep->GetIfAddr())).h});
  REQUIRE(ep->HasLocalIP(our_v6));

  auto local_v6 = llarp::net::IPPacket::make_udp(
      our_v6,
      llarp::net::ToNet(llarp::huint16_t{1111}),
      mapped_dst,
      llarp::net::ToNet(llarp::huint16_t{2222}),
      payload);
  llarp::test::run_fn(ep->actor(), [&] { ep->HandleGotUserPacket(std::move(local_v6)); });
  {
    std::scoped_lock lk{ep->sent_mtx};
    REQUIRE(ep->sent.size() == 1);
    CHECK(ep->sent[0].proto == llarp::service::ProtocolType::TrafficV6);
  }

  // Outbound IPv6 packet from a foreign IPv6 source (!= m_OurIP and != m_OurIPv6) must use
  // ProtocolType::Exit.
  const auto foreign_src = make_v6("2001:db8::99");
  auto forwarded_v6 = llarp::net::IPPacket::make_udp(
      foreign_src,
      llarp::net::ToNet(llarp::huint16_t{1111}),
      mapped_dst,
      llarp::net::ToNet(llarp::huint16_t{2222}),
      payload);
  llarp::test::run_fn(ep->actor(), [&] { ep->HandleGotUserPacket(std::move(forwarded_v6)); });
  {
    std::scoped_lock lk{ep->sent_mtx};
    REQUIRE(ep->sent.size() == 2);
    CHECK(ep->sent[1].proto == llarp::service::ProtocolType::Exit);
  }

  ep->Stop();
  ep->actor().stop();
  loop->stop();
}

TEST_CASE(
    "TunEndpoint ObtainIPForAddr erases evicted keys from AddrToIP and SNodes", "[handlers][tun]")
{
  llarp::test::TestRouter router;
  auto plat = std::make_shared<RecordingVPNPlatform>();
  router._vpnPlatform = plat;
  router.m_RoutePoker->Start(&router);

  auto ep = std::make_shared<TestableTunEndpoint>(&router, &router.hiddenServiceContext());
  ep->init_identity();

  llarp::NetworkConfig net_conf{};
  net_conf.m_ifname = "llarp-ut-m42";
  // /30 gives base .1 (our IP), highest .3, and exactly one allocatable pool IP (.2).
  net_conf.m_ifaddr = llarp::IPRange::FromIPv4(10, 99, 2, 1, 30);
  llarp::DnsConfig dns_conf{};
  REQUIRE(ep->Configure(net_conf, dns_conf));

  ep->actor().start("test-tun-m42");
  REQUIRE(ep->SetupTun());

  llarp::service::Identity id1;
  llarp::service::Identity id2;
  id1.RegenerateKeys();
  id2.RegenerateKeys();
  const auto addr1 = id1.pub.Addr();
  const auto addr2 = id2.pub.Addr();

  const auto ip1 = ep->ObtainIPForAddr(addr1);
  REQUIRE(ip1 != llarp::net::ipv6addr_t{});
  REQUIRE(ep->HasAddress(addr1.as_array()));
  REQUIRE(ep->has_snode_entry(addr1.as_array()));

  router.fakeLoop->nowMs += 1000;
  const auto ip2 = ep->ObtainIPForAddr(addr2);
  REQUIRE(ip2 == ip1);
  CHECK_FALSE(ep->HasAddress(addr1.as_array()));
  CHECK_FALSE(ep->has_snode_entry(addr1.as_array()));
  CHECK(ep->HasAddress(addr2.as_array()));
  CHECK(ep->has_snode_entry(addr2.as_array()));
  const auto owner = ep->ObtainAddrForIP(ip2);
  REQUIRE(owner.has_value());
  REQUIRE(std::holds_alternative<llarp::service::Address>(*owner));
  CHECK(std::get<llarp::service::Address>(*owner) == addr2);

  ep->Stop();
  ep->actor().stop();
}

TEST_CASE("ExitEndpoint uses shared_from_this and releases weak loops cleanly", "[handlers][exit]")
{
  STATIC_REQUIRE(std::is_base_of_v<
                 std::enable_shared_from_this<llarp::handlers::ExitEndpoint>,
                 llarp::handlers::ExitEndpoint>);

  llarp::test::TestRouter router{std::make_shared<llarp::test::FakeEventLoop>(), true};
  auto loop = std::make_shared<ScriptedEventLoop>();
  loop->delay_packet_yield = true;
  const llarp::net::ipv4addr_t src_ip = llarp::net::ipaddr_ipv4_bits(10, 0, 0, 2);
  const llarp::net::ipv4addr_t dst_ip = llarp::net::ipaddr_ipv4_bits(10, 0, 0, 1);
  const std::array<byte_t, 2> body{0x01, 0x02};
  loop->packets_to_yield.push_back(llarp::net::IPPacket::make_udp(
      src_ip,
      llarp::net::ToNet(llarp::huint16_t{1000}),
      dst_ip,
      llarp::net::ToNet(llarp::huint16_t{2000}),
      body));
  auto plat = std::make_shared<RecordingVPNPlatform>();
  router._loop = loop;
  router._vpnPlatform = plat;

  llarp::NetworkConfig net_conf{};
  net_conf.m_endpointType = "null";
  llarp::DnsConfig dns_conf{};

  llarp::exit::Context ctx{&router};
  ctx.AddExitEndpoint("ut-exit", net_conf, dns_conf);
  auto ep = ctx.GetExitEndpoint("ut-exit");
  REQUIRE(ep != nullptr);
  std::weak_ptr<llarp::handlers::ExitEndpoint> weak_ep = ep;
  CHECK(weak_ep.lock() == ep);

  llarp::dns::MessageHeader hdr{};
  llarp::dns::Message query{hdr};
  llarp::dns::Question q{};
  q.qname = "localhost.loki.";
  q.qtype = llarp::dns::qTypeA;
  q.qclass = llarp::dns::qClassIN;
  query.questions.push_back(q);
  auto src = std::make_shared<NullPacketSource>();
  const bool hooked = llarp::test::run_on(
      router.logicActor(),
      ep->MaybeHookDNS(src, query, llarp::SockAddr{"127.0.0.1:53"}, llarp::SockAddr{"127.0.0.1:4001"}));
  CHECK(hooked);
  llarp::test::wait_idle(router.logicActor());

  ctx.Stop();
  ep.reset();
  llarp::test::run_on(router.logicActor(), ctx.Tick(router.Now()));
  CHECK(weak_ep.expired());

  // Releasing delayed packet and firing ticker after destruction must exit cleanly without UAF.
  REQUIRE_NOTHROW(loop->release_packets());
  REQUIRE_NOTHROW(loop->ticker->fire());
  loop->stop();
}

TEST_CASE("ExitEndpoint Tick stops expired SNodeSession before erasing", "[handlers][exit]")
{
  llarp::test::TestRouter router{std::make_shared<llarp::test::FakeEventLoop>(), true};
  auto plat = std::make_shared<RecordingVPNPlatform>();
  router._vpnPlatform = plat;

  auto ep = std::make_shared<llarp::handlers::ExitEndpoint>("ut-m43", &router);
  llarp::NetworkConfig net_conf{};
  net_conf.m_endpointType = "null";
  llarp::DnsConfig dns_conf{};
  ep->Configure(net_conf, dns_conf);
  REQUIRE(ep->Start());

  const auto peer = llarp::test::MakeKeyedRC();
  router.AddRC(peer.rc);

  std::promise<std::shared_ptr<llarp::exit::BaseSession>> obtained;
  auto fut = obtained.get_future();
  router.logicActor().dispatch(
      [ep, rid = peer.id(), &obtained]() -> llarp::runtime::Task<void> {
        auto sess = co_await ep->ObtainSNodeSession(rid);
        obtained.set_value(std::move(sess));
      });
  llarp::test::wait_idle(router.logicActor());
  REQUIRE(fut.wait_for(std::chrono::milliseconds{0}) == std::future_status::timeout);

  // Expiring the session via Tick must call Stop() before erasing so WaitReady() resumes cleanly.
  llarp::test::run_on(router.logicActor(), ep->Tick(router.Now() + llarp::exit::LifeSpan + 1s));
  REQUIRE(fut.wait_for(std::chrono::seconds{5}) == std::future_status::ready);
  CHECK(fut.get() == nullptr);

  ep->Stop();
}

TEST_CASE("ExitEndpoint Flush preserves IPv6 ServiceProtocol", "[handlers][exit]")
{
  llarp::test::TestRouter router{std::make_shared<llarp::test::FakeEventLoop>(), true};
  auto plat = std::make_shared<RecordingVPNPlatform>();
  router._vpnPlatform = plat;

  auto ep = std::make_shared<llarp::handlers::ExitEndpoint>("ut-proto", &router);
  llarp::NetworkConfig net_conf{};
  net_conf.m_ifname = "llarp-ut-proto";
  net_conf.m_ifaddr = llarp::IPRange{"fd00:77::1/64"};
  llarp::DnsConfig dns_conf{};
  ep->Configure(net_conf, dns_conf);
  REQUIRE(ep->Start());
  REQUIRE(ep->SupportsV6());

  llarp::PathID_t rx_id{};
  std::fill_n(rx_id.data(), rx_id.size(), byte_t{0x11});
  llarp::PathID_t tx_id{};
  std::fill_n(tx_id.data(), tx_id.size(), byte_t{0x22});
  auto hop = std::make_shared<CapturingTransitHop>(router.logicActor());
  hop->info.upstream = router.PublicKey();
  hop->info.rxID = rx_id;
  hop->info.txID = tx_id;
  hop->started = router.Now();
  hop->lifetime = 10min;
  router.pathContext().PutTransitHop(hop);

  const auto client = llarp::test::MakeKeyedRC();
  const llarp::PubKey client_pk{client.rc.pubkey};
  REQUIRE(ep->AllocateNewExit(client_pk, rx_id, false));
  const auto client_ip = ep->GetIPForIdent(client_pk);
  const std::array<byte_t, 4> payload{'t', 'e', 's', 't'};
  auto pkt = llarp::net::IPPacket::make_udp(
      ep->GetIfAddr(),
      llarp::net::ToNet(llarp::huint16_t{4000}),
      client_ip,
      llarp::net::ToNet(llarp::huint16_t{5000}),
      payload);
  REQUIRE(pkt.IsV6());

  ep->OnInetPacket(std::move(pkt));
  ep->Flush();
  llarp::test::wait_idle(router.logicActor());

  {
    std::scoped_lock lk{hop->mtx};
    REQUIRE(hop->captured_protocols.size() == 1);
    CHECK(hop->captured_protocols[0] == llarp::service::ProtocolType::TrafficV6);
  }

  ep->Stop();
}

TEST_CASE("tun::AddressMap allocates, evicts, and persists entries", "[handlers][tun]")
{
  llarp::handlers::tun::AddressMap map;
  map.ourRange = llarp::IPRange::FromIPv4(10, 99, 4, 1, 30);
  map.ourIP = map.ourRange.addr;
  map.InitAllocator();

  llarp::service::Identity id1;
  llarp::service::Identity id2;
  id1.RegenerateKeys();
  id2.RegenerateKeys();
  const auto addr1 = id1.pub.Addr();
  const auto addr2 = id2.pub.Addr();

  const auto ip1 = map.ObtainIPForAddr(addr1, 100s, "test-tun");
  REQUIRE(ip1 != llarp::net::ipv6addr_t{});
  CHECK(map.HasLocalIP(ip1));
  CHECK(map.HasAddress(addr1.as_array()));
  CHECK_FALSE(map.IsSNode(addr1.as_array()));

  // Pool has exactly one allocatable IP (.2); next allocation evicts addr1.
  const auto ip2 = map.ObtainIPForAddr(addr2, 200s, "test-tun");
  REQUIRE(ip2 == ip1);
  CHECK_FALSE(map.HasAddress(addr1.as_array()));
  CHECK(map.HasAddress(addr2.as_array()));

  const auto tempFile = fs::temp_directory_path() / "llarp-tun-addr-map-test.bt";
  fs::remove(tempFile);
  map.persistFile = tempFile;
  map.SaveToDisk("test-tun", [](const llarp::service::Address&) { return true; });

  llarp::handlers::tun::AddressMap reloaded;
  reloaded.ourRange = map.ourRange;
  reloaded.ourIP = map.ourIP;
  reloaded.InitAllocator();
  reloaded.persistFile = tempFile;
  reloaded.LoadFromDisk(200s, "test-tun");
  CHECK(reloaded.HasAddress(addr2.as_array()));
  CHECK(reloaded.HasLocalIP(ip2));
  fs::remove(tempFile);
}

TEST_CASE("tun::ExitRouter caches exit selection and validates inbound exits", "[handlers][tun]")
{
  llarp::test::TestRouter router;
  llarp::handlers::tun::ExitRouter exitRouter;
  llarp::net::IPRangeMap<llarp::service::Address> exitMap;

  llarp::service::Identity exit1;
  llarp::service::Identity exit2;
  exit1.RegenerateKeys();
  exit2.RegenerateKeys();
  const auto addr1 = exit1.pub.Addr();
  const auto addr2 = exit2.pub.Addr();
  const auto dst = llarp::net::ExpandV4(llarp::net::ipaddr_ipv4_bits(8, 8, 8, 8));

  exitMap.Insert(llarp::IPRange::FromIPv4(8, 8, 8, 0, 24), addr1);
  size_t stratCalls = 0;
  auto pickFirst = [&stratCalls](std::unordered_set<llarp::service::Address> c) {
    ++stratCalls;
    return *c.begin();
  };

  const auto chosen1 = exitRouter.ObtainExitAddressFor(dst, router.Net(), exitMap, pickFirst);
  REQUIRE(chosen1.has_value());
  CHECK(*chosen1 == addr1);
  CHECK(stratCalls == 1);

  // Subsequent lookup hits cache and does not re-run selection strategy.
  const auto chosen2 = exitRouter.ObtainExitAddressFor(dst, router.Net(), exitMap, pickFirst);
  REQUIRE(chosen2.has_value());
  CHECK(*chosen2 == addr1);
  CHECK(stratCalls == 1);

  CHECK(exitRouter.MatchesInboundExit(dst, addr1));
  CHECK_FALSE(exitRouter.MatchesInboundExit(dst, addr2));
}

TEST_CASE(
    "exit::BaseSession ReadyWaiter unregisters when destroyed while suspended", "[exit][session]")
{
  llarp::test::TestRouter router{std::make_shared<llarp::test::FakeEventLoop>(), true};
  const auto peer = llarp::test::MakeKeyedRC();
  auto sess = std::make_shared<llarp::exit::SNodeSession>(
      peer.id(), std::shared_ptr<llarp::vpn::IPacketSink>{}, &router, 1, 1, false, nullptr);
  REQUIRE_FALSE(sess->IsReady());

  bool resumed = false;
  auto makeWaiter = [&sess, &resumed]() -> llarp::runtime::Task<void> {
    (void)co_await sess->WaitReady();
    resumed = true;
  };
  auto task = makeWaiter();
  auto h = task.release();
  h.resume();
  REQUIRE_FALSE(resumed);

  // Destroy the suspended coroutine frame before BaseSession::Stop() resolves pending waiters.
  h.destroy();

  REQUIRE_NOTHROW(sess->Stop());
  CHECK_FALSE(resumed);
}

TEST_CASE("ExitEndpoint initializes m_PermitExit from NetworkConfig::m_AllowExit", "[handlers][exit]")
{
  const auto client = llarp::test::MakeKeyedRC();
  const llarp::PubKey client_pk{client.rc.pubkey};
  llarp::PathID_t rx_id{};
  std::fill_n(rx_id.data(), rx_id.size(), byte_t{0x33});
  llarp::PathID_t tx_id{};
  std::fill_n(tx_id.data(), tx_id.size(), byte_t{0x44});

  auto addHop = [&](llarp::test::TestRouter& router) {
    auto hop = std::make_shared<CapturingTransitHop>(router.logicActor());
    hop->info.upstream = router.PublicKey();
    hop->info.rxID = rx_id;
    hop->info.txID = tx_id;
    hop->started = router.Now();
    hop->lifetime = 10min;
    router.pathContext().PutTransitHop(hop);
  };

  // Default config has m_AllowExit == false: internet exit requests must be denied.
  {
    llarp::test::TestRouter router{std::make_shared<llarp::test::FakeEventLoop>(), true};
    router._vpnPlatform = std::make_shared<RecordingVPNPlatform>();
    auto ep = std::make_shared<llarp::handlers::ExitEndpoint>("ut-exit-deny", &router);
    llarp::NetworkConfig net_conf{};
    net_conf.m_ifname = "llarp-ut-deny";
    net_conf.m_ifaddr = llarp::IPRange::FromIPv4(10, 66, 0, 1, 24);
    llarp::DnsConfig dns_conf{};
    ep->Configure(net_conf, dns_conf);
    REQUIRE(ep->Start());
    addHop(router);
    CHECK_FALSE(ep->AllocateNewExit(client_pk, rx_id, /*wantInternet=*/true));
    ep->Stop();
  }

  // Explicit m_AllowExit == true permits internet exit allocation.
  {
    llarp::test::TestRouter router{std::make_shared<llarp::test::FakeEventLoop>(), true};
    router._vpnPlatform = std::make_shared<RecordingVPNPlatform>();
    auto ep = std::make_shared<llarp::handlers::ExitEndpoint>("ut-exit-allow", &router);
    llarp::NetworkConfig net_conf{};
    net_conf.m_ifname = "llarp-ut-allow";
    net_conf.m_ifaddr = llarp::IPRange::FromIPv4(10, 67, 0, 1, 24);
    net_conf.m_AllowExit = true;
    llarp::DnsConfig dns_conf{};
    ep->Configure(net_conf, dns_conf);
    REQUIRE(ep->Start());
    addHop(router);
    CHECK(ep->AllocateNewExit(client_pk, rx_id, /*wantInternet=*/true));
    ep->Stop();
  }
}
