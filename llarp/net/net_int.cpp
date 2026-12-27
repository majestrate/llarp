#include <llarp/util/alloc.h>
#include <llarp/net/net_int.hpp>
#include <llarp/net/ip.hpp>
#include <string>
#include <variant>

#include <llarp/encoding/endian.hpp>
#include <algorithm>
#include <charconv>

namespace llarp::net
{
  huint16_t
  ToHost(port_t x)
  {
    return huint16_t{llarp::big_to_host(x.n)};
  }

  huint32_t
  ToHost(ipv4addr_t x)
  {
    return huint32_t{llarp::big_to_host(x.n)};
  }

  huint128_t
  ToHost(ipv6addr_t x)
  {
    return {ntoh128(x.n)};
  }

  port_t
  ToNet(huint16_t x)
  {
    return port_t{llarp::host_to_big(x.h)};
  }

  ipv4addr_t
  ToNet(huint32_t x)
  {
    return ipv4addr_t{llarp::host_to_big(x.h)};
  }

  ipv6addr_t
  ToNet(huint128_t x)
  {
    return ipv6addr_t{hton128(x.h)};
  }
}  // namespace llarp::net

namespace llarp
{

  template <>
  void
  huint32_t::ToV6(V6Container& c)
  {
    c.resize(16);
    std::ranges::fill(c, 0);
    llarp::write_host_as_big(h, c.data() + 12);
    c[11] = 0xff;
    c[10] = 0xff;
  }

  template <>
  void
  huint128_t::ToV6(V6Container& c)
  {
    c.resize(16);
    const in6_addr addr = net::HUIntToIn6(*this);
    std::ranges::copy(addr.s6_addr, c.begin());
  }

  template <>
  std::string
  huint32_t::ToString() const
  {
    uint32_t n = htonl(h);
    char tmp[INET_ADDRSTRLEN] = {0};
    if (!inet_ntop(AF_INET, (void*)&n, tmp, sizeof(tmp)))
      return "";
    return tmp;
  }

  template <>
  std::string
  huint128_t::ToString() const
  {
    auto addr = ntoh128(h);
    char tmp[INET6_ADDRSTRLEN] = {0};
    if (!inet_ntop(AF_INET6, (void*)&addr, tmp, sizeof(tmp)))
      return "";
    return tmp;
  }

  template <>
  bool
  huint16_t::FromString(const std::string& str)
  {
    uint16_t val = 0;
    const auto* begin = str.data();
    const auto* end = begin + str.size();
    const auto [ptr, ec] = std::from_chars(begin, end, val);
    if (ec == std::errc{} && ptr == end)
    {
      h = val;
      return true;
    }
    return false;
  }

  template <>
  bool
  huint32_t::FromString(const std::string& str)
  {
    uint32_t n;
    if (!inet_pton(AF_INET, str.c_str(), &n))
      return false;
    h = ntohl(n);
    return true;
  }

  template <>
  bool
  huint128_t::FromString(const std::string& str)
  {
    llarp::uint128_t i;
    if (!inet_pton(AF_INET6, str.c_str(), &i))
      return false;
    h = ntoh128(i);
    return true;
  }

  template <>
  std::string
  nuint32_t::ToString() const
  {
    char tmp[INET_ADDRSTRLEN] = {0};
    if (!inet_ntop(AF_INET, (void*)&n, tmp, sizeof(tmp)))
      return "";
    return tmp;
  }

  template <>
  std::string
  nuint128_t::ToString() const
  {
    char tmp[INET6_ADDRSTRLEN] = {0};
    if (!inet_ntop(AF_INET6, (void*)&n, tmp, sizeof(tmp)))
      return "";
    return tmp;
  }

  template <>
  std::string
  huint16_t::ToString() const
  {
    return std::to_string(h);
  }

  template <>
  std::string
  nuint16_t::ToString() const
  {
    return std::to_string(ntohs(n));
  }

  std::string
  net::ToString(const ipaddr_t& ipaddr)
  {
    return std::visit([](const auto& ip) { return ip.ToString(); }, ipaddr);
  }

}  // namespace llarp
