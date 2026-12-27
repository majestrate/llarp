#pragma once
#include <llarp/net/net_int.hpp>

namespace llarp::net::detail
{
  /// get a netmask with the highest numset bits set
  constexpr huint128_t
  netmask_ipv6_bits(uint32_t numset)
  {
    if (numset == 0)
      return huint128_t{0};
    if (numset >= 128)
      return ~huint128_t{0};
    return ~huint128_t{0} << static_cast<int>(128u - numset);
  }

  /// get a netmask given some /N range
  constexpr huint32_t
  netmask_ipv4_bits(uint32_t num)
  {
    if (num == 0)
      return huint32_t{0};
    if (num >= 32)
      return huint32_t{0xFFFF'FFFFu};
    return huint32_t{0xFFFF'FFFFu << (32u - num)};
  }

  constexpr huint32_t
  ipaddr_ipv4_bits(uint32_t a, uint32_t b, uint32_t c, uint32_t d)
  {
    return huint32_t{(d) | (c << 8) | (b << 16) | (a << 24)};
  }
}  // namespace llarp::net::detail

namespace llarp::net
{
  // IPv4 mapped address live at ::ffff:0:0/96
  constexpr std::array<uint8_t, 12> ipv4_map_prefix{0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xff};

  ipv6addr_t
  ipaddr_netmask_bits(uint32_t bits, int af);

  ipv6addr_t
  netmask_ipv6_bits(uint32_t bits);

  ipv4addr_t
  ipaddr_ipv4_bits(uint32_t a, uint32_t b, uint32_t c, uint32_t d);

}  // namespace llarp::net
