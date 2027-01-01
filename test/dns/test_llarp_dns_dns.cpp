#include <actor_test_util.hpp>
#include <catch2/catch.hpp>
#include <llarp/dns/dns.hpp>
#include <llarp/dns/message.hpp>
#include <llarp/dns/name.hpp>
#include <llarp/dns/rr.hpp>
#include <llarp/dns/server.hpp>
#include <llarp/dns/srv_data.hpp>
#include <llarp/ev/ev.hpp>
#include <llarp/ev/tcp_handle.hpp>
#include <llarp/ev/udp_handle.hpp>
#include <llarp/net/net.hpp>
#include <llarp/net/ip.hpp>
#include <llarp/net/sock_addr.hpp>
#include <llarp/runtime/actor.hpp>
#include <llarp/util/buffer.hpp>

#include <algorithm>
#include <atomic>
#include <chrono>
#include <coroutine>
#include <future>
#include <memory>
#include <optional>
#include <system_error>
#include <vector>

constexpr auto tld = ".loki";

TEST_CASE("Test Has TLD", "[dns]")
{
  llarp::dns::Question question;
  question.qname = "a.loki.";
  CHECK(question.HasTLD(tld));
  question.qname = "a.loki..";
  CHECK(not question.HasTLD(tld));
  question.qname = "bepis.loki.";
  CHECK(question.HasTLD(tld));
  question.qname = "bepis.logi.";
  CHECK(not question.HasTLD(tld));
  question.qname = "a.net.";
  CHECK(not question.HasTLD(tld));
  question.qname = "a.boki.";
  CHECK(not question.HasTLD(tld));
  question.qname = "t.co.";
  CHECK(not question.HasTLD(tld));
};

TEST_CASE("Test Is Localhost.loki", "[dns]")
{
  llarp::dns::Question question;

  question.qname = "localhost.loki.";
  CHECK(question.IsLocalhost());
  question.qname = "foo.localhost.loki.";
  CHECK(question.IsLocalhost());
  question.qname = "foo.bar.localhost.loki.";
  CHECK(question.IsLocalhost());

  question.qname = "something.loki.";
  CHECK(not question.IsLocalhost());
  question.qname = "localhost.something.loki.";
  CHECK(not question.IsLocalhost());
  question.qname = "notlocalhost.loki.";
  CHECK(not question.IsLocalhost());
};

TEST_CASE("Test Get Subdomains" , "[dns]")
{
  llarp::dns::Question question;
  std::string expected;

  question.qname = "localhost.loki.";
  expected = "";
  CHECK(question.Subdomains() == expected);

  question.qname = "foo.localhost.loki.";
  expected = "foo";
  CHECK(question.Subdomains() == expected);

  question.qname = "foo.bar.localhost.loki.";
  expected = "foo.bar";
  CHECK(question.Subdomains() == expected);

  // not legal, but test it anyway
  question.qname = ".localhost.loki.";
  expected = "";
  CHECK(question.Subdomains() == expected);

  question.qname = ".loki.";
  expected = "";
  CHECK(question.Subdomains() == expected);

  question.qname = "loki.";
  expected = "";
  CHECK(question.Subdomains() == expected);

  question.qname = ".";
  expected = "";
  CHECK(question.Subdomains() == expected);

  question.qname = "";
  expected = "";
  CHECK(question.Subdomains() == expected);
};

TEST_CASE("Test PTR records", "[dns]")
{
  llarp::huint128_t expected =
      llarp::net::ToHost(llarp::net::ExpandV4(llarp::net::ipaddr_ipv4_bits(10, 10, 10, 1)));
  auto ip = llarp::dns::DecodePTR("1.10.10.10.in-addr.arpa.");
  CHECK(ip);
  CHECK(*ip == expected);

  expected.h.upper = 0x0123456789abcdefUL;
  expected.h.lower = 0xeeee888812341234UL;
  ip = llarp::dns::DecodePTR("4.3.2.1.4.3.2.1.8.8.8.8.e.e.e.e.f.e.d.c.b.a.9.8.7.6.5.4.3.2.1.0.ip6.arpa.");
  CHECK(ip);
  CHECK(
      llarp::to_hex(std::span<const byte_t>{reinterpret_cast<const byte_t*>(&expected.h), 16})
      == llarp::to_hex(std::span<const byte_t>{reinterpret_cast<const byte_t*>(&ip->h), 16}));
  CHECK(*ip == expected);
}

TEST_CASE("Test Serialize Header", "[dns]")
{
  std::array<byte_t, 1500> data{};
  auto storage = std::span<byte_t>(data);
  auto buf = storage;
  llarp::dns::MessageHeader hdr, other;
  hdr.id       = 0x1234;
  hdr.fields   = (1 << 15);
  hdr.qd_count = 1;
  hdr.an_count = 1;
  hdr.ns_count = 0;
  hdr.ar_count = 0;
  
  CHECK(hdr.Encode(buf));
  CHECK(llarp::span_consumed(storage, buf).size() == llarp::dns::MessageHeader::Size);

  // rewind
  buf = storage;

  CHECK(other.Decode(buf));
  CHECK(hdr == other);
  CHECK(other.id == 0x1234);
  CHECK(other.fields == (1 << 15));
}

TEST_CASE("Test Serialize Name" , "[dns]")
{
  const std::string name     = "whatever.tld";
  const std::string expected = "whatever.tld.";
  std::array<byte_t, 1500> data{};
  std::span<byte_t> buf(data);
  
  CHECK(llarp::dns::EncodeNameTo(buf, name));

  buf = std::span<byte_t>{data};
  
  CHECK(buf.data()[0] == 8);
  CHECK(buf.data()[1] == 'w');
  CHECK(buf.data()[2] == 'h');
  CHECK(buf.data()[3] == 'a');
  CHECK(buf.data()[4] == 't');
  CHECK(buf.data()[5] == 'e');
  CHECK(buf.data()[6] == 'v');
  CHECK(buf.data()[7] == 'e');
  CHECK(buf.data()[8] == 'r');
  CHECK(buf.data()[9] == 3);
  CHECK(buf.data()[10] == 't');
  CHECK(buf.data()[11] == 'l');
  CHECK(buf.data()[12] == 'd');
  CHECK(buf.data()[13] == 0);
  auto other = llarp::dns::DecodeName(buf);
  CHECK(other);
  CHECK(expected == *other);
}

TEST_CASE("Test serialize question", "[dns]")
{
  const std::string name          = "whatever.tld";
  const std::string expected_name = name + ".";
  llarp::dns::Question q, other;

  std::array<byte_t, 1500> data{};
  std::span<byte_t> buf(data);
  
  q.qname  = name;
  q.qclass = 1;
  q.qtype  = 1;
  CHECK(q.Encode(buf));

  buf = std::span<byte_t>{data};
  
  CHECK(other.Decode(buf));
  CHECK(other.qname == expected_name);
  CHECK(q.qclass == other.qclass);
  CHECK(q.qtype == other.qtype);
}

TEST_CASE("Test Encode/Decode RData" , "[dns]")
{
  std::array<byte_t, 1500> data{};
  std::span<byte_t> buf(data);

  static constexpr size_t rdatasize = 32;
  llarp::dns::RR_RData_t rdata(rdatasize);
  std::ranges::fill(rdata, 'a');
  llarp::dns::RR_RData_t other_rdata;

  auto storage = buf;
  CHECK(llarp::dns::EncodeRData(buf, rdata));
  CHECK(llarp::span_consumed(storage, buf).size() == rdatasize + sizeof(uint16_t));

  buf = storage;
  
  CHECK(llarp::dns::DecodeRData(buf, other_rdata));
  CHECK(rdata == other_rdata);
}

TEST_CASE("Test reserved names", "[dns]")
{
    using namespace llarp::dns;
    CHECK(NameIsReserved("loki.loki"));
    CHECK(NameIsReserved("loki.loki."));
    CHECK(NameIsReserved("snode.loki"));
    CHECK(NameIsReserved("snode.loki."));
    CHECK(NameIsReserved("foo.loki.loki"));
    CHECK(NameIsReserved("foo.loki.loki."));
    CHECK(NameIsReserved("bar.snode.loki"));
    CHECK(NameIsReserved("bar.snode.loki."));
    CHECK_FALSE(NameIsReserved("barsnode.loki."));
    CHECK_FALSE(NameIsReserved("barsnode.loki"));
    CHECK_FALSE(NameIsReserved("alltheloki.loki"));
    CHECK_FALSE(NameIsReserved("alltheloki.loki."));
}

TEST_CASE("DNS bounds and malformed input safety", "[dns]")
{
  SECTION("DecodeName handles root-only name with trimTrailingDot")
  {
    std::array<byte_t, 1> raw{0x00};
    std::span<byte_t> buf{raw};
    auto res = llarp::dns::DecodeName(buf, true);
    REQUIRE(res.has_value());
    CHECK(res->empty());
  }

  SECTION("DecodeName rejects truncated name without null terminator")
  {
    std::array<byte_t, 4> raw{0x03, 'a', 'b', 'c'};
    std::span<byte_t> buf{raw};
    auto res = llarp::dns::DecodeName(buf, true);
    CHECK_FALSE(res.has_value());
  }

  SECTION("EncodeNameTo checks buffer bounds before writing length and terminator")
  {
    std::array<byte_t, 4> exact_no_term{};
    std::span<byte_t> buf{exact_no_term};
    // "abc" needs 1 (len) + 3 ("abc") + 1 (root 0) = 5 bytes; 4 bytes must fail safely.
    CHECK_FALSE(llarp::dns::EncodeNameTo(buf, "abc"));

    std::span<byte_t> empty_buf{};
    CHECK_FALSE(llarp::dns::EncodeNameTo(empty_buf, "abc"));
  }

  SECTION("AddTXTReply rejects oversized text without OOB write")
  {
    llarp::dns::Question q{};
    q.qname = "txt.loki.";
    q.qtype = llarp::dns::qTypeTXT;
    q.qclass = llarp::dns::qClassIN;
    llarp::dns::Message msg{q};
    CHECK_THROWS_AS(msg.AddTXTReply(std::string(2048, 'x')), std::length_error);

    // 300-byte TXT should split into 255 + 45 chunks cleanly
    llarp::dns::Message msg2{q};
    REQUIRE_NOTHROW(msg2.AddTXTReply(std::string(300, 'a')));
    REQUIRE(msg2.answers.size() == 1);
    REQUIRE(msg2.answers[0].rData.size() == 1 + 255 + 1 + 45);
    CHECK(msg2.answers[0].rData[0] == 255);
    CHECK(msg2.answers[0].rData[256] == 45);
  }

  SECTION("MaybeParseDNSMessage rejects forged huge counts without giant allocation")
  {
    std::array<byte_t, llarp::dns::MessageHeader::Size> raw{};
    auto buf = std::span<byte_t>{raw};
    llarp::dns::MessageHeader hdr{};
    hdr.id = 0x4242;
    hdr.fields = 0;
    hdr.qd_count = 65535;
    hdr.an_count = 65535;
    hdr.ns_count = 65535;
    hdr.ar_count = 65535;
    REQUIRE(hdr.Encode(buf));

    auto parsed = llarp::dns::MaybeParseDNSMessage(std::span<byte_t>{raw});
    CHECK_FALSE(parsed.has_value());
  }
}

namespace
{
  struct FakeUDPHandle final : public llarp::UDPHandle
  {
    struct SentPacket
    {
      llarp::SockAddr dest;
      std::vector<byte_t> data;
    };

    std::optional<llarp::SockAddr> bound;
    std::vector<SentPacket> sent;
    std::atomic<bool> closed{false};
    std::atomic<std::vector<llarp::UDPPacket>*> pending{nullptr};
    std::atomic<void*> waiter{nullptr};

    ~FakeUDPHandle() override
    {
      delete pending.exchange(nullptr, std::memory_order_acq_rel);
    }

    bool
    listen(const llarp::SockAddr& addr) override
    {
      bound = addr;
      return true;
    }

    llarp::runtime::Task<bool>
    send(const llarp::SockAddr& dest, std::span<const byte_t> buf) override
    {
      sent.push_back(SentPacket{dest, std::vector<byte_t>{buf.begin(), buf.end()}});
      co_return true;
    }

    void
    Deliver(llarp::SockAddr from, std::span<const byte_t> buf)
    {
      auto* batch = new std::vector<llarp::UDPPacket>{};
      batch->push_back(llarp::UDPPacket{from, llarp::OwnedBuffer{buf}});
      delete pending.exchange(batch, std::memory_order_acq_rel);
      if (auto* addr = waiter.exchange(nullptr, std::memory_order_acq_rel))
        std::coroutine_handle<>::from_address(addr).resume();
    }

    llarp::runtime::Task<std::vector<llarp::UDPPacket>>
    recv() override
    {
      struct RecvAwaiter
      {
        FakeUDPHandle* self;

        bool
        await_ready() const noexcept
        {
          return self->pending.load(std::memory_order_acquire) != nullptr
              or self->closed.load(std::memory_order_acquire);
        }

        bool
        await_suspend(std::coroutine_handle<> h) noexcept
        {
          self->waiter.store(h.address(), std::memory_order_release);
          if (self->pending.load(std::memory_order_acquire) != nullptr
              or self->closed.load(std::memory_order_acquire))
          {
            return self->waiter.exchange(nullptr, std::memory_order_acq_rel) != h.address();
          }
          return true;
        }

        std::vector<llarp::UDPPacket>
        await_resume() const
        {
          if (auto* batch = self->pending.exchange(nullptr, std::memory_order_acq_rel))
          {
            auto out = std::move(*batch);
            delete batch;
            return out;
          }
          return {};
        }
      };

      co_return co_await RecvAwaiter{.self = this};
    }

    void
    close() override
    {
      closed.store(true, std::memory_order_release);
      if (auto* addr = waiter.exchange(nullptr, std::memory_order_acq_rel))
        std::coroutine_handle<>::from_address(addr).resume();
    }

    std::optional<llarp::SockAddr>
    LocalAddr() const override
    {
      return bound;
    }
  };

  struct FakeTCPConnection final : public llarp::TCPConnection
  {
    std::vector<byte_t> response;
    std::promise<void> closedPromise;
    std::atomic<bool> wasClosed{false};

    FakeTCPConnection(llarp::TCPConnectionPool& pool, std::vector<byte_t> resp)
        : llarp::TCPConnection{pool}, response{std::move(resp)}
    {}

    llarp::runtime::Task<std::error_code>
    Send(std::span<const byte_t>) override
    {
      co_return std::error_code{};
    }

    llarp::runtime::AsyncGenerator<RecvResult>
    RecvAll() override
    {
      co_yield RecvResult{llarp::OwnedBuffer{std::span<const byte_t>{response}}, std::error_code{}};
      co_return;
    }

    llarp::runtime::Task<void>
    Close() override
    {
      if (not wasClosed.exchange(true, std::memory_order_acq_rel))
        closedPromise.set_value();
      co_return;
    }

    llarp::SockAddr
    LocalAddr() const override
    {
      return llarp::SockAddr{"127.0.0.1:0"};
    }

    llarp::SockAddr
    RemoteAddr() const override
    {
      return llarp::SockAddr{"127.0.0.1:53"};
    }

    int
    Bind(llarp::SockAddr) override
    {
      return 0;
    }

    bool
    Start() override
    {
      return true;
    }
  };

  struct FakeTCPConnectionPool final : public llarp::TCPConnectionPool
  {
    std::shared_ptr<FakeTCPConnection> nextConn;

    llarp::runtime::Task<ConnectResult>
    Connect(llarp::SockAddr, std::optional<llarp::SockAddr>) override
    {
      if (nextConn)
        co_return ConnectResult{nextConn, std::error_code{}};
      co_return ConnectResult{nullptr, std::make_error_code(std::errc::connection_refused)};
    }

    std::shared_ptr<llarp::TCPAcceptor>
    CreateAcceptor() override
    {
      return nullptr;
    }

    void
    CloseAll() override
    {}

   protected:
    std::shared_ptr<llarp::TCPConnection>
    MakeConnection(std::optional<llarp::SockAddr>) override
    {
      return nullptr;
    }
  };

  struct FakeDNSLoop final : public llarp::EventLoop
  {
    struct SleepNode
    {
      std::coroutine_handle<> handle{};
      SleepNode* next{nullptr};
    };

    std::vector<std::shared_ptr<FakeUDPHandle>> udps;
    FakeTCPConnectionPool tcpPool;
    std::atomic<bool> stopping{false};
    std::atomic<SleepNode*> sleepHead{nullptr};

    void
    WakeAllSleepers()
    {
      stopping.store(true, std::memory_order_release);
      auto* node = sleepHead.exchange(nullptr, std::memory_order_acq_rel);
      while (node)
      {
        auto h = node->handle;
        node = node->next;
        h.resume();
      }
    }

    void
    run() override
    {}

    bool
    running() const override
    {
      return not stopping.load(std::memory_order_acquire);
    }

    llarp_time_t
    time_now() const override
    {
      return 0s;
    }

    llarp::runtime::Task<void>
    schedule_soon() override
    {
      co_return;
    }

    llarp::runtime::Task<void>
    sleep(llarp_time_t, llarp::runtime::Actor& resume_on) override
    {
      struct SleepAwaiter
      {
        FakeDNSLoop* self;
        SleepNode node{};

        bool
        await_ready() const noexcept
        {
          return self->stopping.load(std::memory_order_acquire);
        }

        bool
        await_suspend(std::coroutine_handle<> h) noexcept
        {
          node.handle = h;
          auto* head = self->sleepHead.load(std::memory_order_relaxed);
          do
          {
            node.next = head;
          } while (not self->sleepHead.compare_exchange_weak(
              head, &node, std::memory_order_release, std::memory_order_relaxed));
          if (self->stopping.load(std::memory_order_acquire))
            self->WakeAllSleepers();
          return true;
        }

        void
        await_resume() const noexcept
        {}
      };

      co_await SleepAwaiter{.self = this};
      co_await resume_on.defer();
    }

    std::shared_ptr<llarp::EventLoopPoller>
    add_poller(int) override
    {
      return nullptr;
    }

    llarp::runtime::AsyncGenerator<llarp::net::IPPacket>
    add_network_interface(std::shared_ptr<llarp::vpn::NetworkInterface>) override
    {
      co_return;
    }

    std::shared_ptr<llarp::EventLoopTicker>
    make_ticker() override
    {
      return nullptr;
    }

    void
    stop() override
    {
      WakeAllSleepers();
    }

    std::shared_ptr<llarp::UDPHandle>
    make_udp() override
    {
      auto h = std::make_shared<FakeUDPHandle>();
      udps.push_back(h);
      return h;
    }

    std::shared_ptr<llarp::EventLoopWakeup>
    make_waker() override
    {
      return nullptr;
    }

    std::shared_ptr<llarp::EventLoopRepeater>
    make_repeater() override
    {
      return nullptr;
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
      return tcpPool;
    }
  };

  struct FakePacketSource final : public llarp::dns::PacketSource_Base
  {
    std::vector<std::vector<byte_t>> replies;

    bool
    WouldLoop(const llarp::SockAddr&, const llarp::SockAddr&) const override
    {
      return false;
    }

    llarp::runtime::Task<void>
    SendTo(const llarp::SockAddr&, const llarp::SockAddr&, std::span<const byte_t> buf) const override
    {
      const_cast<FakePacketSource*>(this)->replies.emplace_back(buf.begin(), buf.end());
      co_return;
    }

    void
    Stop() override
    {}

    std::optional<llarp::SockAddr>
    BoundOn() const override
    {
      return llarp::SockAddr{"127.0.0.1:53"};
    }
  };

  struct FakeQueryJob final : public llarp::dns::QueryJob_Base
  {
    size_t sendCount = 0;

    explicit FakeQueryJob(llarp::dns::Message q) : llarp::dns::QueryJob_Base{std::move(q)}
    {}

    llarp::runtime::Task<void>
    SendReply(std::span<const byte_t>) override
    {
      ++sendCount;
      co_return;
    }
  };

  std::vector<byte_t>
  EncodeFrameTCP(std::span<const byte_t> msg)
  {
    std::vector<byte_t> out(msg.size() + 2);
    out[0] = static_cast<byte_t>((msg.size() >> 8U) & 0xffU);
    out[1] = static_cast<byte_t>(msg.size() & 0xffU);
    std::ranges::copy(msg, out.data() + 2);
    return out;
  }
}  // namespace

TEST_CASE("ResourceRecord::HasCNameForTLD guards names no longer than tld", "[dns]")
{
  auto make_cname = [](std::string_view target) {
    std::array<byte_t, 256> tmp{};
    auto storage = std::span<byte_t>{tmp};
    auto buf = storage;
    REQUIRE(llarp::dns::EncodeNameTo(buf, target));
    const auto encoded = llarp::span_consumed(storage, buf);
    llarp::dns::RR_RData_t rdata(encoded.begin(), encoded.end());
    return llarp::dns::ResourceRecord{"alias.example.", llarp::dns::qTypeCNAME, std::move(rdata)};
  };

  CHECK_FALSE(make_cname("hi").HasCNameForTLD(".loki"));
  CHECK_FALSE(make_cname("loki").HasCNameForTLD(".loki"));
  CHECK(make_cname("foo.loki").HasCNameForTLD(".loki"));

  llarp::dns::ResourceRecord non_cname{"a.loki.", llarp::dns::qTypeA, {}};
  CHECK_FALSE(non_cname.HasCNameForTLD(".loki"));
}

TEST_CASE("DNS AddServFail clears sections, ToBuffer grows dynamically, and Cancel/MaybeHookDNS handle encode errors", "[dns]")
{
  // AddServFail clears answers, authorities, and additional
  llarp::dns::Question q{};
  q.qname = "example.com.";
  q.qtype = llarp::dns::qTypeA;
  q.qclass = llarp::dns::qClassIN;
  llarp::dns::Message msg{q};
  msg.answers.emplace_back();
  msg.authorities.emplace_back();
  msg.additional.emplace_back();
  msg.hdr_fields = llarp::dns::flags_RD;
  msg.AddServFail();
  CHECK(msg.answers.empty());
  CHECK(msg.authorities.empty());
  CHECK(msg.additional.empty());
  CHECK((msg.hdr_fields & llarp::dns::flags_RCODEServFail) != 0);
  CHECK((msg.hdr_fields & llarp::dns::flags_QR) != 0);
  CHECK((msg.hdr_fields & llarp::dns::flags_RD) == 0);

  // ToBuffer grows past 1500 bytes
  llarp::dns::Message big{q};
  big.AddTXTReply(std::string(900, 'a'));
  big.AddTXTReply(std::string(900, 'b'));
  big.AddTXTReply(std::string(900, 'c'));
  auto encoded = big.ToBuffer();
  CHECK(encoded.sz > 1500);

  // Unencodable question (label > 63 bytes) throws from ToBuffer, but Cancel & MaybeHookDNS catch it
  llarp::dns::Question bad_q{};
  bad_q.qname = std::string(64, 'x') + ".com.";
  bad_q.qtype = llarp::dns::qTypeA;
  bad_q.qclass = llarp::dns::qClassIN;
  llarp::dns::Message bad_msg{bad_q};
  CHECK_THROWS_AS(bad_msg.ToBuffer(), std::runtime_error);

  llarp::runtime::Actor actor;
  actor.start("test-dns-cancel");
  FakeQueryJob job{bad_msg};
  REQUIRE_NOTHROW(llarp::test::run_on(actor, job.Cancel()));
  CHECK(job.sendCount == 0);

  auto loop = std::make_shared<FakeDNSLoop>();
  llarp::DnsConfig conf{};
  conf.m_upstreamDNS.emplace_back("1.1.1.1:53");
  llarp::dns::Server server{loop, actor, conf, 0};
  auto resolver = server.MakeDefaultResolver();
  REQUIRE(resolver != nullptr);
  auto src = std::make_shared<FakePacketSource>();
  bool handled = false;
  REQUIRE_NOTHROW(
      handled = llarp::test::run_on(
          actor,
          resolver->MaybeHookDNS(
              src, bad_msg, llarp::SockAddr{"127.0.0.1:53"}, llarp::SockAddr{"127.0.0.1:40000"})));
  CHECK(handled);
  CHECK(src->replies.empty());

  resolver->Down();
  loop->WakeAllSleepers();
  llarp::test::run_fn(actor, [] {});
  actor.stop();
}

TEST_CASE("DNS forwarder uses separate IPv4 and IPv6 upstream UDP sockets", "[dns]")
{
  llarp::runtime::Actor actor;
  actor.start("test-dns-families");
  auto loop = std::make_shared<FakeDNSLoop>();

  const llarp::SockAddr v4_upstream{"1.1.1.1:53"};
  const llarp::SockAddr v6_upstream{"2606:4700:4700::1111", llarp::huint16_t{53}};
  llarp::DnsConfig conf{};
  conf.m_upstreamDNS = {v4_upstream, v6_upstream};

  llarp::dns::Server server{loop, actor, conf, 0};
  auto resolver = server.MakeDefaultResolver();
  REQUIRE(resolver != nullptr);
  REQUIRE(loop->udps.size() == 2);

  auto udp4 = loop->udps[0];
  auto udp6 = loop->udps[1];
  REQUIRE(udp4->bound.has_value());
  REQUIRE(udp6->bound.has_value());
  CHECK(udp4->bound->isIPv4());
  CHECK(udp6->bound->isIPv6());

  auto src = std::make_shared<FakePacketSource>();
  llarp::dns::Question q{};
  q.qname = "example.com.";
  q.qtype = llarp::dns::qTypeA;
  q.qclass = llarp::dns::qClassIN;
  llarp::dns::Message m1{q};
  m1.hdr_id = 0x1001;
  llarp::dns::Message m2{q};
  m2.hdr_id = 0x1002;

  REQUIRE(llarp::test::run_on(
      actor,
      resolver->MaybeHookDNS(
          src, m1, llarp::SockAddr{"127.0.0.1:53"}, llarp::SockAddr{"127.0.0.1:40001"})));
  REQUIRE(llarp::test::run_on(
      actor,
      resolver->MaybeHookDNS(
          src, m2, llarp::SockAddr{"127.0.0.1:53"}, llarp::SockAddr{"127.0.0.1:40002"})));

  REQUIRE(udp4->sent.size() == 1);
  CHECK(udp4->sent[0].dest == v4_upstream);
  REQUIRE(udp6->sent.size() == 1);
  CHECK(udp6->sent[0].dest == v6_upstream);

  resolver->Down();
  llarp::test::run_fn(actor, [] {});
  loop->WakeAllSleepers();
  llarp::test::run_fn(actor, [] {});
  actor.stop();
}

TEST_CASE("DNS forwarder rejects TCP fallback response with mismatched ID", "[dns]")
{
  llarp::runtime::Actor actor;
  actor.start("test-dns-tcp-id");
  auto loop = std::make_shared<FakeDNSLoop>();

  const llarp::SockAddr upstream{"1.1.1.1:53"};
  llarp::DnsConfig conf{};
  conf.m_upstreamDNS = {upstream};

  llarp::dns::Server server{loop, actor, conf, 0};
  auto resolver = server.MakeDefaultResolver();
  REQUIRE(resolver != nullptr);
  REQUIRE(loop->udps.size() == 1);
  auto udp = loop->udps[0];

  // Prepare a spoofed TCP response whose ID matches query B (0x2222), not query A (0x1111)
  llarp::dns::MessageHeader tcp_hdr{};
  tcp_hdr.id = 0x2222;
  tcp_hdr.fields = llarp::dns::flags_QR | llarp::dns::flags_RA;
  std::array<byte_t, llarp::dns::MessageHeader::Size> tcp_raw{};
  auto tcp_span = std::span<byte_t>{tcp_raw};
  REQUIRE(tcp_hdr.Encode(tcp_span));
  auto tcp_conn = std::make_shared<FakeTCPConnection>(loop->tcpPool, EncodeFrameTCP(tcp_raw));
  auto closed_future = tcp_conn->closedPromise.get_future();
  loop->tcpPool.nextConn = tcp_conn;

  llarp::dns::Question q{};
  q.qname = "example.com.";
  q.qtype = llarp::dns::qTypeA;
  q.qclass = llarp::dns::qClassIN;
  llarp::dns::Message qa{q};
  qa.hdr_id = 0x1111;
  llarp::dns::Message qb{q};
  qb.hdr_id = 0x2222;

  auto srcA = std::make_shared<FakePacketSource>();
  auto srcB = std::make_shared<FakePacketSource>();
  REQUIRE(llarp::test::run_on(
      actor,
      resolver->MaybeHookDNS(
          srcA, qa, llarp::SockAddr{"127.0.0.1:53"}, llarp::SockAddr{"127.0.0.1:40011"})));
  REQUIRE(llarp::test::run_on(
      actor,
      resolver->MaybeHookDNS(
          srcB, qb, llarp::SockAddr{"127.0.0.1:53"}, llarp::SockAddr{"127.0.0.1:40022"})));

  // Deliver a truncated UDP reply for query A to trigger TCP fallback
  llarp::dns::MessageHeader tc_hdr{};
  tc_hdr.id = 0x1111;
  tc_hdr.fields = llarp::dns::flags_QR | llarp::dns::flags_TC;
  std::array<byte_t, llarp::dns::MessageHeader::Size> tc_raw{};
  auto tc_span = std::span<byte_t>{tc_raw};
  REQUIRE(tc_hdr.Encode(tc_span));
  udp->Deliver(upstream, tc_raw);

  REQUIRE(closed_future.wait_for(std::chrono::seconds{2}) == std::future_status::ready);
  llarp::test::run_fn(actor, [] {});
  CHECK(tcp_conn->wasClosed.load());
  CHECK(srcA->replies.empty());
  CHECK(srcB->replies.empty());

  resolver->Down();
  llarp::test::run_fn(actor, [] {});
  loop->WakeAllSleepers();
  llarp::test::run_fn(actor, [] {});
  actor.stop();
}

TEST_CASE("DNS AddSRVReply and AddTXTReply guard empty questions and missing dots", "[dns]")
{
  llarp::dns::MessageHeader hdr{};
  hdr.id = 1;
  llarp::dns::Message empty{hdr};
  llarp::dns::SRVData srv{};
  srv.service_proto = "_http._tcp";
  srv.priority = 1;
  srv.weight = 1;
  srv.port = 80;
  srv.target = "";

  empty.AddSRVReply({srv});
  CHECK(empty.answers.empty());
  empty.AddTXTReply("hello");
  CHECK(empty.answers.empty());

  // Missing dots in qname when srv.target is empty must return NXDOMAIN
  for (std::string_view bad_name : {"nodots", "one.dot"})
  {
    llarp::dns::Question q{};
    q.qname = std::string{bad_name};
    q.qtype = llarp::dns::qTypeSRV;
    q.qclass = llarp::dns::qClassIN;
    llarp::dns::Message m{q};
    m.AddSRVReply({srv});
    CHECK(m.answers.empty());
    CHECK((m.hdr_fields & llarp::dns::flags_RCODENameError) != 0);
  }

  // Valid _service._proto.domain. extracts domain.
  llarp::dns::Question good_q{};
  good_q.qname = "_http._tcp.example.loki.";
  good_q.qtype = llarp::dns::qTypeSRV;
  good_q.qclass = llarp::dns::qClassIN;
  llarp::dns::Message good_m{good_q};
  good_m.AddSRVReply({srv});
  REQUIRE(good_m.answers.size() == 1);
  CHECK(good_m.answers[0].rr_type == llarp::dns::qTypeSRV);
}

TEST_CASE("DNS DecodePTR preserves nibble order for asymmetric IPv6 PTR addresses", "[dns]")
{
  llarp::huint128_t expected{};
  expected.h.upper = 0x20010db800000000UL;
  expected.h.lower = 0x0000000000000123UL;
  auto ip = llarp::dns::DecodePTR(
      "3.2.1.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.8.b.d.0.1.0.0.2.ip6.arpa.");
  REQUIRE(ip.has_value());
  CHECK(*ip == expected);

  CHECK_FALSE(llarp::dns::DecodePTR(
      "z.2.1.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.8.b.d.0.1.0.0.2.ip6.arpa."));
}

TEST_CASE("DNS SRVData fromString, IsValid, and tuple round-trip", "[dns][srv]")
{
  llarp::dns::SRVData srv{};

  // Valid SRV with .loki target
  REQUIRE(srv.fromString("_http._tcp 10 20 8080 example.loki"));
  CHECK(srv.service_proto == "_http._tcp");
  CHECK(srv.priority == 10);
  CHECK(srv.weight == 20);
  CHECK(srv.port == 8080);
  CHECK(srv.target == "example.loki");
  CHECK(srv.IsValid());

  const auto roundtrip = llarp::dns::SRVData::fromTuple(srv.toTuple());
  CHECK(roundtrip == srv);
  CHECK(std::hash<llarp::dns::SRVData>{}(roundtrip) == std::hash<llarp::dns::SRVData>{}(srv));

  // Valid SRV with empty target (refers to query name)
  llarp::dns::SRVData empty_target{};
  REQUIRE(empty_target.fromString("_xmpp._tcp 5 0 5222"));
  CHECK(empty_target.target.empty());
  CHECK(empty_target.IsValid());

  // Valid SRV with "." target (authoritative no-service)
  llarp::dns::SRVData dot_target{};
  REQUIRE(dot_target.fromString("_xmpp._tcp 0 0 0 ."));
  CHECK(dot_target.target == ".");
  CHECK(dot_target.IsValid());

  // Invalid targets: non-.loki/.snode domain, trailing dot, oversized target, missing fields
  llarp::dns::SRVData bad{};
  CHECK_FALSE(bad.fromString("_http._tcp 10 20 80 example.com"));
  CHECK_FALSE(bad.fromString("_http._tcp 10 20 80 example.loki."));
  CHECK_FALSE(bad.fromString("_http._tcp 10 20"));
  CHECK_FALSE(bad.fromString("_http._tcp notanumber 20 80"));

  llarp::dns::SRVData huge{};
  huge.service_proto = "_http._tcp";
  huge.target = std::string(llarp::dns::SRVData::TARGET_MAX_SIZE + 5, 'a') + ".loki";
  CHECK_FALSE(huge.IsValid());
}

TEST_CASE("DNS MaybeParseDNSMessage rejects compression pointer loops and OOB pointers", "[dns]")
{
  // 12-byte DNS header with QDCOUNT=1 followed by a self-referencing pointer 0xC0 0x0C.
  std::array<byte_t, 18> self_loop{};
  self_loop[0] = 0x12;
  self_loop[1] = 0x34;
  self_loop[5] = 0x01;  // qd_count = 1
  self_loop[12] = 0xC0;
  self_loop[13] = 0x0C;  // points to offset 12 (itself!)
  self_loop[14] = 0x00;
  self_loop[15] = 0x01;  // QTYPE A
  self_loop[16] = 0x00;
  self_loop[17] = 0x01;  // QCLASS IN
  CHECK_FALSE(llarp::dns::MaybeParseDNSMessage(self_loop).has_value());

  // Out-of-bounds compression pointer 0xC0 0xFF.
  std::array<byte_t, 18> oob_ptr = self_loop;
  oob_ptr[13] = 0xFF;
  CHECK_FALSE(llarp::dns::MaybeParseDNSMessage(oob_ptr).has_value());
}
