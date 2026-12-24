#include <llarp/util/alloc.h>
#include <llarp/net/net.hpp>
#include <llarp/net/net_if.hpp>
#include <stdexcept>
#include <llarp/constants/platform.hpp>

#include <arpa/inet.h>

#include <llarp/net/bogon_ranges.hpp>
#include <llarp/net/ip.hpp>
#include <llarp/net/ip_range.hpp>
#include <llarp/util/logging.hpp>
#include <llarp/util/str.hpp>

#ifdef ANDROID
#include <llarp/android/ifaddrs.h>
#else
#include <ifaddrs.h>
#endif

#include <cstdio>
#include <set>
#include <type_traits>
#include <unordered_map>

namespace llarp::net
{
  class Platform_Impl : public Platform
  {
    template <typename Visit_t>
    void
    iter_all(Visit_t&& visit) const
    {
      ifaddrs* raw_addrs{nullptr};
      if (getifaddrs(&raw_addrs))
        throw std::runtime_error{fmt::format("getifaddrs(): {}", strerror(errno))};

      std::unique_ptr<ifaddrs, decltype(&::freeifaddrs)> addrs{raw_addrs, &::freeifaddrs};
      for (auto next = addrs.get(); next; next = next->ifa_next)
        visit(next);
    }

   public:
    std::string
    LoopbackInterfaceName() const override
    {
      std::string ifname;
      iter_all([this, &ifname](auto i) {
        if (i and i->ifa_addr and i->ifa_addr->sa_family == AF_INET)
        {
          const SockAddr addr{*i->ifa_addr};
          if (IsLoopbackAddress(addr.getIP()))
          {
            ifname = i->ifa_name;
          }
        }
      });
      if (ifname.empty())
        throw std::runtime_error{"we have no ipv4 loopback interface for some ungodly reason"};
      return ifname;
    }

    std::optional<std::string>
    GetBestNetIF(int af) const override
    {
      std::optional<std::string> found;
      iter_all([this, &found, af](auto i) {
        if (found)
          return;
        if (i and i->ifa_addr and i->ifa_addr->sa_family == af)
        {
          if (not IsBogon(*i->ifa_addr))
          {
            found = i->ifa_name;
          }
        }
      });

      return found;
    }

    std::optional<IPRange>
    FindFreeRange() const override
    {
      std::set<IPRange> currentRanges;
      iter_all([&currentRanges](auto i) {
        if (i and i->ifa_addr and i->ifa_netmask and i->ifa_addr->sa_family == AF_INET)
        {
          ipv4addr_t addr{reinterpret_cast<sockaddr_in*>(i->ifa_addr)->sin_addr.s_addr};
          ipv4addr_t mask{reinterpret_cast<sockaddr_in*>(i->ifa_netmask)->sin_addr.s_addr};
          currentRanges.emplace(IPRange::FromIPv4(addr, mask));
        }
      });

      return IPRange::FindPrivateRange(currentRanges);
    }

    std::optional<int>
    GetInterfaceIndex(ipaddr_t) const override
    {
      // todo: implement me
      return std::nullopt;
    }

    std::optional<std::string>
    FindFreeTun() const override
    {
      int num = 0;
      while (num < 255)
      {
        std::string ifname = fmt::format("llarp{}", num);
        if (GetInterfaceAddr(ifname, AF_INET) == std::nullopt)
          return ifname;
        num++;
      }
      return std::nullopt;
    }

    std::optional<SockAddr>
    GetInterfaceAddr(std::string_view ifname, int af) const override
    {
      std::optional<SockAddr> addr;
      iter_all([&addr, af, ifname = std::string{ifname}](auto i) {
        if (addr)
          return;
        if (i and i->ifa_addr and i->ifa_addr->sa_family == af and i->ifa_name == ifname)
          addr = llarp::SockAddr{*i->ifa_addr};
      });
      return addr;
    }

    std::optional<SockAddr>
    AllInterfaces(SockAddr fallback) const override
    {
      std::optional<SockAddr> found;
      iter_all([fallback, &found](auto i) {
        if (found)
          return;
        if (i == nullptr or i->ifa_addr == nullptr)
          return;
        if (i->ifa_addr->sa_family != fallback.Family())
          return;
        SockAddr addr{*i->ifa_addr};
        if (addr == fallback)
          found = addr;
      });

      // 0.0.0.0 is used in our compat shim as our public ip so we check for that special case
      const auto zero = IPRange::FromIPv4(0, 0, 0, 0, 8);
      // when we cannot find an address but we are looking for 0.0.0.0 just default to the old
      // style
      if (not found and (fallback.isIPv4() and zero.Contains(fallback.getIPv4())))
        found = Wildcard(fallback.Family());
      return found;
    }

    bool
    HasInterfaceAddress(ipaddr_t ip) const override
    {
      bool found{false};
      iter_all([&found, ip](auto i) {
        if (found)
          return;

        if (not(i and i->ifa_addr))
          return;
        const auto fam = i->ifa_addr->sa_family;
        if (fam != AF_INET and fam != AF_INET6)
          return;
        const SockAddr addr{*i->ifa_addr};
        found = std::visit(
            [&ip](auto&& x) {
              return std::visit(
                  [&x](auto&& y) {
                    if constexpr (
                        std::is_same_v<std::decay_t<decltype(x)>, std::decay_t<decltype(y)>>)
                      return x == y;
                    return false;
                  },
                  ip);
            },
            addr.getIP());
      });
      return found;
    }
    std::vector<InterfaceInfo>
    AllNetworkInterfaces() const override
    {
      std::unordered_map<std::string, InterfaceInfo> ifmap;
      iter_all([&ifmap](auto* i) {
        if (i == nullptr or i->ifa_addr == nullptr or i->ifa_netmask == nullptr)
          return;

        const auto fam = i->ifa_addr->sa_family;
        if (fam != AF_INET and fam != AF_INET6)
          return;

        auto& ent = ifmap[i->ifa_name];
        if (ent.name.empty())
        {
          ent.name = i->ifa_name;
          ent.index = if_nametoindex(i->ifa_name);
        }
        SockAddr addr{*i->ifa_addr};
        SockAddr mask{*i->ifa_netmask};
        ent.addrs.emplace_back(addr.getIPv6(), mask.getIPv6());
      });
      std::vector<InterfaceInfo> all;
      for (auto& [name, ent] : ifmap)
        all.emplace_back(std::move(ent));
      return all;
    }
  };

  const Platform_Impl g_plat{};

  const Platform*
  Platform::Default_ptr()
  {
    return &g_plat;
  }

  SockAddr
  Platform::Wildcard(int af) const
  {
    if (af == AF_INET)
    {
      sockaddr_in addr{};
      addr.sin_family = AF_INET;
      addr.sin_addr.s_addr = htonl(INADDR_ANY);
      addr.sin_port = htons(0);
      return SockAddr{addr};
    }
    if (af == AF_INET6)
    {
      sockaddr_in6 addr6{};
      addr6.sin6_family = AF_INET6;
      addr6.sin6_port = htons(0);
      addr6.sin6_addr = IN6ADDR_ANY_INIT;
      return SockAddr{addr6};
    }
    throw std::invalid_argument{fmt::format("{} is not a valid address family", af)};
  }

  SockAddr
  Platform::WildcardWithPort(port_t port, int af) const
  {
    auto addr = Wildcard(af);
    addr.setPort(port);
    return addr;
  }

  bool
  Platform::IsLoopbackAddress(ipaddr_t ip) const
  {
    const IPRange loopback4 = IPRange::FromIPv4(127, 0, 0, 0, 8);
    const IPRange loopback6{
        net::ipv6addr_t::from_host(uint128_t{0UL, 1UL}), netmask_ipv6_bits(128)};
    return var::visit(
        [&loopback4, &loopback6](auto&& addr) {
          return loopback4.Contains(addr) or loopback6.Contains(addr);
        },
        ip);
  }

  bool
  Platform::IsWildcardAddress(ipaddr_t ip) const
  {
    return var::visit([](auto&& addr) { return not addr.n; }, ip);
  }

  std::optional<SockAddr>
  Platform::MaybeInferPublicAddr(port_t default_port, int af) const
  {
    std::optional<SockAddr> maybe_addr;
    if (auto maybe_ifname = GetBestNetIF(af))
      maybe_addr = GetInterfaceAddr(*maybe_ifname, af);

    if (maybe_addr)
      maybe_addr->setPort(default_port);
    return maybe_addr;
  }

  std::optional<net::ipv6addr_t>
  Platform::GetInterfaceIPv6Address(std::string_view ifname) const
  {
    if (auto maybe_addr = GetInterfaceAddr(ifname, AF_INET6))
      return maybe_addr->getIPv6();
    return std::nullopt;
  }

  bool
  Platform::IsBogon(const SockAddr& addr) const
  {
    return IsBogonIP(addr.getIPv6());
  }

  bool
  Platform::IsBogonRange(const IPRange& range) const
  {
    // special case for 0.0.0.0/0
    if (range.IsV4() and range.netmask_bits == netmask_ipv6_bits(96))
      return false;
    // special case for ::/0
    if (IsWildcardAddress(range.netmask_bits))
      return false;
    return IsBogonIP(range.addr) or IsBogonIP(range.HighestAddr());
  }

  bool
  Platform::IsBogonIP(const net::ipaddr_t& addr) const
  {
    return IsBogonIP(
        var::visit(
            [](auto&& ip) {
              if constexpr (std::is_same_v<net::ipv4addr_t, std::decay_t<decltype(ip)>>)
                return ExpandV4(ip);
              else
                return ip;
            },
            addr));
  }

  bool
  Platform::IsBogonIP(const net::ipv6addr_t& addr) const
  {
    if (not IPRange::V4MappedRange().Contains(addr))
    {
      for (const auto& v6_range : bogonRanges_v6)
      {
        if (v6_range.Contains(addr))
          return true;
      }
      return false;
    }
    const auto v4_addr = net::TruncateV6(addr);
    for (const auto& v4_range : bogonRanges_v4)
    {
      if (v4_range.Contains(v4_addr))
        return true;
    }
    return false;
  }
}  // namespace llarp::net
