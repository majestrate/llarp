#include <llarp/net/net_bits.hpp>

namespace llarp::net
{
  ipv6addr_t
  ipaddr_netmask_bits(uint32_t bits, int af)
  {
    if (af == AF_INET6)
      return ToNet(detail::netmask_ipv6_bits(bits));
    return ExpandV4(ToNet(detail::netmask_ipv4_bits(bits)));
  }

  ipv6addr_t
  netmask_ipv6_bits(uint32_t bits)
  {
    return ipaddr_netmask_bits(bits, AF_INET6);
  }

  ipv4addr_t
  ipaddr_ipv4_bits(uint32_t a, uint32_t b, uint32_t c, uint32_t d)
  {
    return ToNet(detail::ipaddr_ipv4_bits(a, b, c, d));
  }
}  // namespace llarp::net
