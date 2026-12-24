#include <llarp/util/alloc.h>
#include <llarp/net/address_info.hpp>
#include <stdexcept>

#include <arpa/inet.h>
#include <llarp/net/sock_addr.hpp>
#include <llarp/net/net.hpp>
#include <llarp/util/mem.h>
#include <netinet/in.h>

#include <cstring>
#include <algorithm>

namespace llarp
{
  bool
  operator==(const AddressInfo& lhs, const AddressInfo& rhs)
  {
    // we don't care about rank
    return lhs.pubkey == rhs.pubkey && lhs.port == rhs.port && lhs.dialect == rhs.dialect
        && lhs.ip == rhs.ip;
  }

  bool
  operator<(const AddressInfo& lhs, const AddressInfo& rhs)
  {
    const auto l_ip = net::ToHost(lhs.ip);
    const auto r_ip = net::ToHost(rhs.ip);
    return std::tie(lhs.rank, l_ip, lhs.port) < std::tie(rhs.rank, r_ip, rhs.port);
  }

  std::variant<nuint32_t, nuint128_t>
  AddressInfo::IP() const
  {
    return SockAddr{ip}.getIP();
  }

  void
  AddressInfo::fromSockAddr(const SockAddr& addr)
  {
    const auto* addr6 = static_cast<const sockaddr_in6*>(addr);
    std::ranges::copy(addr6->sin6_addr.s6_addr, reinterpret_cast<uint8_t*>(&ip.n));
    port = addr.getPort();
  }

  std::string
  AddressInfo::ToString() const
  {
    std::array<char, INET6_ADDRSTRLEN> tmp{};
    inet_ntop(AF_INET6, reinterpret_cast<const uint8_t*>(&ip.n), tmp.data(), tmp.size());
    return fmt::format("[{}]:{}", std::string_view{tmp.data()}, port);
  }

  net::ipv4addr_t
  AddressInfo::IPv4() const
  {
    auto ip = IP();
    if (auto* ptr = std::get_if<net::ipv4addr_t>(&ip))
      return *ptr;
    throw std::runtime_error{"no ipv4 address found in address info"};
  }
}  // namespace llarp
