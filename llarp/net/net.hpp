#pragma once

#include <llarp/util/uint128.hpp>
#include <llarp/net/address_info.hpp>
#include <llarp/net/net_int.hpp>
#include <llarp/net/net.h>
#include <llarp/net/ip_range.hpp>
#include <llarp/net/sock_addr.hpp>
#include <llarp/util/mem.hpp>
#include <llarp/util/bits.hpp>

#include <llarp/net/interface_info.hpp>

#include <functional>
#include <cstdlib>  // for itoa
#include <vector>

// for addrinfo
#include <sys/types.h>
#include <sys/socket.h>
#include <netdb.h>

#include <arpa/inet.h>

namespace llarp
{
  inline int
  cmp(const in_addr& a, const in_addr& b)
  {
    return memcmp(&a, &b, sizeof(in_addr));
  }

  inline int
  cmp(const in6_addr& a, const in6_addr& b)
  {
    return memcmp(&a, &b, sizeof(in6_addr));
  }

}  // namespace llarp

namespace llarp::net
{
  /// network platform (all methods virtual so it can be mocked by unit tests)
  class Platform
  {
   public:
    Platform() = default;
    virtual ~Platform() = default;
    Platform(const Platform&) = delete;
    Platform(Platform&&) = delete;

    /// get a pointer to our signleton instance used by main lokinet
    /// unit test mocks will not call this
    static const Platform*
    Default_ptr();

    virtual std::optional<SockAddr>
    AllInterfaces(SockAddr pubaddr) const = 0;

    SockAddr
    Wildcard(int af = AF_INET) const;

    SockAddr
    WildcardWithPort(port_t port, int af = AF_INET) const;

    virtual std::string
    LoopbackInterfaceName() const = 0;

    virtual bool
    HasInterfaceAddress(ipaddr_t ip) const = 0;

    /// return true if ip is considered a loopback address
    bool
    IsLoopbackAddress(ipaddr_t ip) const;

    /// return true if ip is considered a wildcard address
    bool
    IsWildcardAddress(ipaddr_t ip) const;

    virtual std::optional<std::string>
    GetBestNetIF(int af = AF_INET) const = 0;

    std::optional<SockAddr>
    MaybeInferPublicAddr(port_t default_port, int af = AF_INET) const;

    virtual std::optional<IPRange>
    FindFreeRange() const = 0;

    virtual std::optional<std::string>
    FindFreeTun() const = 0;

    virtual std::optional<SockAddr>
    GetInterfaceAddr(std::string_view ifname, int af = AF_INET) const = 0;

    std::optional<net::ipv6addr_t>
    GetInterfaceIPv6Address(std::string_view ifname) const;

    bool
    IsBogon(const SockAddr& addr) const;

    bool
    IsBogonRange(const IPRange& range) const;

    bool
    IsBogonIP(const net::ipaddr_t& addr) const;

    bool
    IsBogonIP(const net::ipv6addr_t& addr) const;

    virtual std::optional<int>
    GetInterfaceIndex(ipaddr_t ip) const = 0;

    /// returns a vector holding all of our network interfaces
    virtual std::vector<InterfaceInfo>
    AllNetworkInterfaces() const = 0;
  };
}  // namespace llarp::net

inline bool
operator==(const in_addr& a, const in_addr& b)
{
  return llarp::cmp(a, b) == 0;
}

inline bool
operator==(const in6_addr& a, const in6_addr& b)
{
  return llarp::cmp(a, b) == 0;
}

inline bool
operator==(const sockaddr_in& a, const sockaddr_in& b)
{
  return a.sin_port == b.sin_port and a.sin_addr.s_addr == b.sin_addr.s_addr;
}

inline bool
operator==(const sockaddr_in6& a, const sockaddr_in6& b)
{
  return a.sin6_port == b.sin6_port and a.sin6_addr == b.sin6_addr;
}

inline bool
operator==(const sockaddr& a, const sockaddr& b)
{
  if (a.sa_family != b.sa_family)
    return false;
  switch (a.sa_family)
  {
    case AF_INET:
      return reinterpret_cast<const sockaddr_in&>(a) == reinterpret_cast<const sockaddr_in&>(b);
    case AF_INET6:
      return reinterpret_cast<const sockaddr_in6&>(a) == reinterpret_cast<const sockaddr_in6&>(b);
    default:
      return false;
  }
}

inline bool
operator<(const in_addr& a, const in_addr& b)
{
  return llarp::cmp(a, b) < 0;
}

inline bool
operator<(const in6_addr& a, const in6_addr& b)
{
  return llarp::cmp(a, b) < 0;
}

inline bool
operator<(const sockaddr_in6& a, const sockaddr_in6& b)
{
  return std::tie(a.sin6_addr, a.sin6_port) < std::tie(b.sin6_addr, b.sin6_port);
}
