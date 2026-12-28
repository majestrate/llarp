#include <llarp/util/mem.hpp>
#include <llarp/net/sock_addr.hpp>
#include <llarp/net/net_if.hpp>
#include <llarp/util/logging.hpp>

#include <catch2/catch.hpp>

TEST_CASE("SockAddr from IPv4", "[SockAddr]")
{
  llarp::SockAddr addr(1, 2, 3, 4);
  CHECK(addr.ToString() == "1.2.3.4:0");
}

TEST_CASE("SockAddr test port", "[SockAddr]")
{
  llarp::SockAddr addr;
  addr.setPort(42);
  CHECK(addr.getPort() == 42);
}

TEST_CASE("SockAddr fromString", "[SockAddr]")
{
  llarp::SockAddr addr;
  CHECK_NOTHROW(addr.fromString("1.2.3.4"));
  CHECK(addr.ToString() == "1.2.3.4:0");

  CHECK(llarp::SockAddr("1.3.5.7").ToString() == "1.3.5.7:0");

  CHECK(llarp::SockAddr("0.0.0.0").ToString() == "0.0.0.0:0");
  CHECK(llarp::SockAddr("0.0.0.0:0").ToString() == "0.0.0.0:0");
  CHECK(llarp::SockAddr("255.255.255.255").ToString() == "255.255.255.255:0");
  CHECK(llarp::SockAddr("255.255.255.255:255").ToString() == "255.255.255.255:255");
  CHECK(llarp::SockAddr("255.255.255.255:65535").ToString() == "255.255.255.255:65535");
  CHECK(llarp::SockAddr("5.6.7.8", llarp::huint16_t{5678}).ToString() == "5.6.7.8:5678");

  CHECK_THROWS_WITH(llarp::SockAddr("abcd"), "abcd is not a valid IPv4 address");

  CHECK_THROWS_WITH(llarp::SockAddr("0.0.0.0:foo"), "foo is not a valid port");

  CHECK_THROWS_WITH(llarp::SockAddr("256.257.258.259"), "256.257.258.259 contains invalid numeric value");

  CHECK_THROWS_WITH(llarp::SockAddr("-1.-2.-3.-4"), "-1.-2.-3.-4 contains invalid numeric value");

  CHECK_THROWS_WITH(llarp::SockAddr("1.2.3"), "1.2.3 is not a valid IPv4 address");

  CHECK_THROWS_WITH(llarp::SockAddr("1.2.3."), "1.2.3. contains invalid numeric value");

  CHECK_THROWS_WITH(llarp::SockAddr(".1.2.3"), ".1.2.3 contains invalid numeric value");

  CHECK_THROWS_WITH(llarp::SockAddr("1.2.3.4.5"), "1.2.3.4.5 is not a valid IPv4 address");

  CHECK_THROWS_WITH(llarp::SockAddr("1.2.3. "), "1.2.3.  contains invalid numeric value");

  CHECK_THROWS_WITH(llarp::SockAddr("1a.2b.3c.4z"), "1a.2b.3c.4z contains invalid numeric value");

  // TODO: there's no reason this couldn't be supported
  CHECK_THROWS_WITH(
      llarp::SockAddr("0xFF.0xFF.0xFF.0xFF"), "0xFF.0xFF.0xFF.0xFF contains invalid numeric value");

  // This *is* supported now; it gives you an empty address (same as default constructed).
  //CHECK_THROWS_WITH(llarp::SockAddr(""), "cannot construct IPv4 from empty string");

  CHECK_THROWS_WITH(llarp::SockAddr(" "), "  is not a valid IPv4 address");

  CHECK_THROWS_WITH(llarp::SockAddr("1.2.3.4:65536"), "65536 is not a valid port");

  CHECK_THROWS_WITH(llarp::SockAddr("1.2.3.4:1a"), "1a is not a valid port");

  CHECK_THROWS_WITH(llarp::SockAddr("5.6.7.8:1234", llarp::huint16_t{5678}), "invalid ip address (port not allowed here): 5.6.7.8:1234");
}

TEST_CASE("SockAddr from sockaddr_in", "[SockAddr]")
{
  sockaddr_in sin4;
  llarp::Zero(std::span<byte_t>{reinterpret_cast<byte_t*>(&sin4), sizeof(sin4)});
  sin4.sin_family = AF_INET;
  sin4.sin_addr.s_addr = inet_addr("127.0.0.1");
  sin4.sin_port = htons(1234);

  llarp::SockAddr addr(sin4);

  CHECK(addr.ToString() == "127.0.0.1:1234");
}

TEST_CASE("SockAddr from sockaddr_in6", "[SockAddr]")
{
  sockaddr_in6 sin6;
  llarp::Zero(std::span<byte_t>{reinterpret_cast<byte_t*>(&sin6), sizeof(sin6)});
  sin6.sin6_family = AF_INET6;
  inet_pton(AF_INET6, "::ffff:127.0.0.1", &sin6.sin6_addr);

  sin6.sin6_port = htons(53);

  llarp::SockAddr addr(sin6);

  CHECK(addr.ToString() == "127.0.0.1:53");
}

TEST_CASE("SockAddr IPv6 fromString validates input, syncs state, and clears empty", "[SockAddr]")
{
  CHECK_THROWS_AS(llarp::SockAddr{"not:a:valid:ipv6"}, std::runtime_error);
  CHECK_THROWS_AS(llarp::SockAddr{"1:2:3"}, std::runtime_error);
  CHECK_THROWS_AS(llarp::SockAddr{":::"}, std::runtime_error);

  llarp::SockAddr v6{"2001:db8::1"};
  CHECK_FALSE(v6.isEmpty());
  CHECK(v6.isIPv6());
  CHECK(v6.ToString() == "[2001:db8::1]:0");

  llarp::SockAddr v6_port{"2001:db8::1", llarp::huint16_t{4242}};
  CHECK_FALSE(v6_port.isEmpty());
  CHECK(v6_port.getPort() == 4242);
  CHECK(v6_port.ToString() == "[2001:db8::1]:4242");

  llarp::SockAddr mapped{"::ffff:10.1.2.3"};
  CHECK_FALSE(mapped.isEmpty());
  CHECK(mapped.isIPv4());
  CHECK(mapped.ToString() == "10.1.2.3:0");
  CHECK(mapped.getIPv4() == llarp::SockAddr{10, 1, 2, 3, llarp::huint16_t{0}}.getIPv4());
}

TEST_CASE("SockAddr setIPv6 clears empty unconditionally", "[SockAddr]")
{
  llarp::SockAddr addr;
  REQUIRE(addr.isEmpty());

  llarp::huint128_t ip6{};
  REQUIRE(ip6.FromString("2001:db8::7"));
  addr.setIPv6(ip6);
  CHECK_FALSE(addr.isEmpty());
  CHECK(addr.isIPv6());
  CHECK(addr.ToString() == "[2001:db8::7]:0");
}

TEST_CASE("SockAddr copy assignment preserves empty state", "[SockAddr]")
{
  llarp::SockAddr dst(1, 2, 3, 4, llarp::huint16_t{80});
  REQUIRE_FALSE(dst.isEmpty());

  const llarp::SockAddr empty;
  REQUIRE(empty.isEmpty());
  dst = empty;
  CHECK(dst.isEmpty());
  CHECK(dst.ToString().empty());

  const llarp::SockAddr populated(5, 6, 7, 8, llarp::huint16_t{53});
  dst = populated;
  CHECK_FALSE(dst.isEmpty());
  CHECK(dst.ToString() == "5.6.7.8:53");
}
