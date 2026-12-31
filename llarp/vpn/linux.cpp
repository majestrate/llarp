#include <llarp/vpn/linux.hpp>

#include <arpa/inet.h>
#include <fcntl.h>
#include <linux/if_tun.h>
#include <linux/rtnetlink.h>
#include <net/if.h>
#include <sys/socket.h>
#include <sys/types.h>
#include <unistd.h>

#include <algorithm>
#include <cstring>
#include <exception>
#include <fstream>
#include <span>
#include <stdexcept>
#include <string_view>

#include <llarp.hpp>
#include <llarp/encoding/endian.hpp>
#include <llarp/net/net.hpp>
#include <llarp/router/abstractrouter.hpp>
#include <llarp/util/ioctl.hpp>
#include <llarp/util/logging.hpp>
#include <llarp/util/non_blocking.hpp>
#include <llarp/util/str.hpp>
#include <llarp/vpn/common.hpp>

namespace llarp::vpn
{
  namespace
  {
    auto logcat = log::Cat("vpn.linux");

    struct in6_ifreq
    {
      in6_addr addr;
      uint32_t prefixlen;
      unsigned int ifindex;
    };
  }  // namespace

  LinuxInterface::LinuxInterface(InterfaceInfo info)
      : NetworkInterface{std::move(info)}
      , m_FD{std::make_unique<util::FD>(::open("/dev/net/tun", O_RDWR))}
  {
    if (m_FD->fd() == -1)
      throw std::runtime_error("cannot open /dev/net/tun " + std::string{strerror(errno)});
    ifreq ifr{};
    in6_ifreq ifr6{};
    {
      ifr.ifr_flags = IFF_TUN | IFF_NO_PI;
      std::ranges::copy(
          std::string_view{m_Info.ifname}.substr(
              0, std::min(m_Info.ifname.size(), sizeof(ifr.ifr_name) - 1)),
          ifr.ifr_name);
      util::IOCTL ioc{*m_FD};
      ioc.ioctl(TUNSETIFF, &ifr);
    }
    vpn::IOCTL control_v4{AF_INET};
    std::unique_ptr<vpn::IOCTL> control_v6;

    control_v4.ioctl(SIOCGIFFLAGS, &ifr);
    const int flags = ifr.ifr_flags;
    control_v4.ioctl(SIOCGIFINDEX, &ifr);
    m_Info.index = ifr.ifr_ifindex;

    for (const auto& ifaddr : m_Info.addrs)
    {
      if (ifaddr.fam == AF_INET)
      {
        sockaddr_in sin{};
        sin.sin_family = AF_INET;
        const nuint32_t addr = net::TruncateV6(ifaddr.range.addr);
        sin.sin_addr.s_addr = addr.n;
        std::memcpy(&ifr.ifr_addr, &sin, sizeof(sin));
        control_v4.ioctl(SIOCSIFADDR, &ifr);

        sockaddr_in sin_mask{};
        sin_mask.sin_family = AF_INET;
        const nuint32_t mask = net::TruncateV6(ifaddr.range.netmask_bits);
        sin_mask.sin_addr.s_addr = mask.n;
        std::memcpy(&ifr.ifr_netmask, &sin_mask, sizeof(sin_mask));
        control_v4.ioctl(SIOCSIFNETMASK, &ifr);
      }
      if (ifaddr.fam == AF_INET6)
      {
        std::ranges::copy(
            std::span{reinterpret_cast<const uint8_t*>(&ifaddr.range.addr.n), 16},
            ifr6.addr.s6_addr);
        ifr6.prefixlen = llarp::bits::count_bits(ifaddr.range.netmask_bits);
        ifr6.ifindex = m_Info.index;
        try
        {
          if (not control_v6)
            control_v6 = std::make_unique<vpn::IOCTL>(AF_INET6);
          control_v6->ioctl(SIOCSIFADDR, &ifr6);
        }
        catch (std::exception& ex)
        {
          log::error(logcat, "we are not allowed to use IPv6 on this system: {}", ex.what());
        }
      }
    }

    // set mtu
    ifr.ifr_mtu = m_Info.mtu;
    control_v4.ioctl(SIOCSIFMTU, &ifr);

    ifr.ifr_flags = static_cast<short>(flags | IFF_UP | IFF_NO_PI);
    control_v4.ioctl(SIOCSIFFLAGS, &ifr);

    util::NonBlocking{*m_FD};
  }

  int
  LinuxInterface::PollFD() const
  {
    return m_FD->fd();
  }

  net::IPPacket
  LinuxInterface::ReadNextPacket()
  {
    std::vector<byte_t> pkt;
    pkt.resize(net::IPPacket::MaxSize);
    const auto sz = read(m_FD->fd(), pkt.data(), pkt.size());
    if (sz < 0)
    {
      if (errno == EAGAIN or errno == EWOULDBLOCK)
      {
        errno = 0;
        return net::IPPacket{};
      }
      throw std::system_error{errno, std::system_category()};
    }
    pkt.resize(static_cast<size_t>(sz));
    return pkt;
  }

  bool
  LinuxInterface::WritePacket(net::IPPacket pkt)
  {
    const auto sz = write(m_FD->fd(), pkt.data(), pkt.size());
    if (sz <= 0)
      return false;
    return sz == static_cast<ssize_t>(pkt.size());
  }

  struct LinuxRouteManager::NLRequest
  {
    nlmsghdr n;
    rtmsg r;
    std::array<char, 128> buf;

    void
    AddData(int type, const void* data, int alen)
    {
      const size_t len = RTA_LENGTH(alen);
      const size_t offset = NLMSG_ALIGN(n.nlmsg_len);
      constexpr size_t buf_offset = offsetof(NLRequest, buf);
      if (offset < buf_offset || offset + RTA_ALIGN(len) > sizeof(*this))
      {
        throw std::length_error{"nlrequest add data overflow"};
      }
      const size_t buf_pos = offset - buf_offset;
      rtattr rta{};
      rta.rta_type = static_cast<unsigned short>(type);
      rta.rta_len = static_cast<unsigned short>(len);
      std::memcpy(buf.data() + buf_pos, &rta, sizeof(rta));
      if (alen > 0)
      {
        std::memcpy(buf.data() + buf_pos + RTA_LENGTH(0), data, static_cast<size_t>(alen));
      }
      n.nlmsg_len = static_cast<__u32>(offset + RTA_ALIGN(len));
    }
  };

  /* Helper structure for ip address data and attributes */
  struct LinuxRouteManager::_inet_addr
  {
    unsigned char family;
    unsigned char bitlen;
    unsigned char data[sizeof(struct in6_addr)];

    _inet_addr(net::ipv4addr_t addr, size_t bits = 32)
    {
      family = AF_INET;
      bitlen = bits;
      std::memcpy(data, &addr.n, 4);
    }

    _inet_addr(net::ipv6addr_t addr, size_t bits = 128)
    {
      family = AF_INET6;
      bitlen = bits;
      std::memcpy(data, &addr.n, 16);
    }
  };

  void
  LinuxRouteManager::Blackhole(int cmd, int flags, int af) const
  {
    NLRequest nl_request{};
    /* Initialize request structure */
    nl_request.n.nlmsg_len = NLMSG_LENGTH(sizeof(struct rtmsg));
    nl_request.n.nlmsg_flags = NLM_F_REQUEST | flags;
    nl_request.n.nlmsg_type = cmd;
    nl_request.n.nlmsg_pid = getpid();
    nl_request.r.rtm_family = af;
    nl_request.r.rtm_table = RT_TABLE_LOCAL;
    nl_request.r.rtm_type = RTN_BLACKHOLE;
    nl_request.r.rtm_scope = RT_SCOPE_UNIVERSE;
    if (af == AF_INET)
    {
      uint32_t addr{};
      nl_request.AddData(RTA_DST, &addr, sizeof(addr));
    }
    else
    {
      uint128_t addr{};
      nl_request.AddData(RTA_DST, &addr, sizeof(addr));
    }
    send(m_FD.fd(), &nl_request, sizeof(nl_request), 0);
  }

  void
  LinuxRouteManager::Route(
      int cmd,
      int flags,
      const _inet_addr& dst,
      const _inet_addr& gw,
      GatewayMode mode,
      unsigned int if_idx) const
  {
    NLRequest nl_request{};

    /* Initialize request structure */
    nl_request.n.nlmsg_len = NLMSG_LENGTH(sizeof(struct rtmsg));
    nl_request.n.nlmsg_flags = NLM_F_REQUEST | flags;
    nl_request.n.nlmsg_type = cmd;
    nl_request.n.nlmsg_pid = getpid();
    nl_request.r.rtm_family = dst.family;
    nl_request.r.rtm_table = RT_TABLE_MAIN;
    if (if_idx)
    {
      nl_request.r.rtm_scope = RT_SCOPE_LINK;
    }
    else
    {
      nl_request.r.rtm_scope = RT_SCOPE_NOWHERE;
    }
    /* Set additional flags if NOT deleting route */
    if (cmd != RTM_DELROUTE)
    {
      nl_request.r.rtm_protocol = RTPROT_BOOT;
      nl_request.r.rtm_type = RTN_UNICAST;
    }

    nl_request.r.rtm_family = dst.family;
    nl_request.r.rtm_dst_len = dst.bitlen;
    nl_request.r.rtm_scope = 0;

    /* Set gateway */
    if (gw.bitlen != 0 and dst.family == AF_INET)
    {
      nl_request.AddData(RTA_GATEWAY, &gw.data, gw.bitlen / 8);
    }
    nl_request.r.rtm_family = gw.family;
    if (mode == GatewayMode::eFirstHop)
    {
      nl_request.AddData(RTA_DST, &dst.data, dst.bitlen / 8);
      /* Set interface */
      nl_request.AddData(RTA_OIF, &if_idx, sizeof(int));
    }
    if (mode == GatewayMode::eUpperDefault)
    {
      if (dst.family == AF_INET)
      {
        nl_request.AddData(RTA_DST, &dst.data, sizeof(uint32_t));
      }
      else
      {
        nl_request.AddData(RTA_OIF, &if_idx, sizeof(int));
        nl_request.AddData(RTA_DST, &dst.data, sizeof(in6_addr));
      }
    }
    /* Send message to the netlink */
    ::send(m_FD.fd(), &nl_request, sizeof(nl_request), 0);
  }

  void
  LinuxRouteManager::DefaultRouteViaInterface(NetworkInterface& vpn, int cmd, int flags)
  {
    const auto& info = vpn.Info();

    const auto maybe = Net().GetInterfaceAddr(info.ifname);
    if (not maybe)
      throw std::runtime_error{"we dont have our own network interface?"};

    const _inet_addr gateway{maybe->getIPv4()};
    const _inet_addr lower{net::ipaddr_ipv4_bits(0, 0, 0, 0), 1};
    const _inet_addr upper{net::ipaddr_ipv4_bits(128, 0, 0, 0), 1};

    Route(cmd, flags, lower, gateway, GatewayMode::eLowerDefault, info.index);
    Route(cmd, flags, upper, gateway, GatewayMode::eUpperDefault, info.index);

    if (const auto maybe6 = Net().GetInterfaceIPv6Address(info.ifname))
    {
      const _inet_addr gateway6{*maybe6, 128};
      for (const std::string str : {"::", "4000::", "8000::", "c000::"})
      {
        const _inet_addr hole6{net::ipv6addr_t::from_string(str), 2};
        Route(cmd, flags, hole6, gateway6, GatewayMode::eUpperDefault, info.index);
      }
    }
  }

  void
  LinuxRouteManager::RouteViaInterface(int cmd, int flags, NetworkInterface& vpn, IPRange range)
  {
    const auto& info = vpn.Info();
    if (range.IsV4())
    {
      const auto maybe = Net().GetInterfaceAddr(info.ifname);
      if (not maybe)
        throw std::runtime_error{"we dont have our own network interface?"};

      const auto gateway = var::visit([](auto&& ip) { return _inet_addr{ip}; }, maybe->getIP());

      const _inet_addr addr{
          net::TruncateV6(range.addr), bits::count_bits(net::TruncateV6(range.netmask_bits))};

      Route(cmd, flags, addr, gateway, GatewayMode::eUpperDefault, info.index);
    }
    else
    {
      const auto maybe = Net().GetInterfaceIPv6Address(info.ifname);
      if (not maybe)
        throw std::runtime_error{"we dont have our own network interface?"};
      const _inet_addr gateway{*maybe, 128};
      const _inet_addr addr{range.addr, bits::count_bits(range.netmask_bits)};
      Route(cmd, flags, addr, gateway, GatewayMode::eUpperDefault, info.index);
    }
  }

  void
  LinuxRouteManager::Route(int cmd, int flags, net::ipaddr_t ip, net::ipaddr_t gateway)
  {
    auto _ip = var::visit([](auto&& i) { return _inet_addr{i}; }, ip);
    auto _gw = var::visit([](auto&& i) { return _inet_addr{i}; }, gateway);

    Route(cmd, flags, _ip, _gw, GatewayMode::eFirstHop, 0);
  }

  LinuxRouteManager::LinuxRouteManager() : m_FD{socket(AF_NETLINK, SOCK_DGRAM, NETLINK_ROUTE)}
  {
    if (m_FD.fd() == -1)
      throw std::runtime_error{"failed to make netlink socket"};
  }

  void
  LinuxRouteManager::AddRoute(net::ipaddr_t ip, net::ipaddr_t gateway)
  {
    Route(RTM_NEWROUTE, NLM_F_CREATE | NLM_F_EXCL, ip, gateway);
  }

  void
  LinuxRouteManager::DelRoute(net::ipaddr_t ip, net::ipaddr_t gateway)
  {
    Route(RTM_DELROUTE, 0, ip, gateway);
  }

  void
  LinuxRouteManager::AddDefaultRouteViaInterface(NetworkInterface& vpn)
  {
    DefaultRouteViaInterface(vpn, RTM_NEWROUTE, NLM_F_CREATE | NLM_F_EXCL);
  }

  void
  LinuxRouteManager::DelDefaultRouteViaInterface(NetworkInterface& vpn)
  {
    DefaultRouteViaInterface(vpn, RTM_DELROUTE, 0);
  }

  void
  LinuxRouteManager::AddRouteViaInterface(NetworkInterface& vpn, IPRange range)
  {
    RouteViaInterface(RTM_NEWROUTE, NLM_F_CREATE | NLM_F_EXCL, vpn, range);
  }

  void
  LinuxRouteManager::DelRouteViaInterface(NetworkInterface& vpn, IPRange range)
  {
    RouteViaInterface(RTM_DELROUTE, 0, vpn, range);
  }

  std::vector<net::ipaddr_t>
  LinuxRouteManager::GetGatewaysNotOnInterface(NetworkInterface& vpn)
  {
    const auto& ifname = vpn.Info().ifname;
    std::vector<net::ipaddr_t> gateways{};
    std::ifstream inf{"/proc/net/route"};
    for (std::string line; std::getline(inf, line);)
    {
      const auto parts = split(line, "\t");
      if (parts.size() < 3)
        continue;
      if (parts[1].find_first_not_of('0') == std::string::npos and parts[0] != ifname)
      {
        const auto& ip = parts[2];
        if ((ip.size() == sizeof(uint32_t) * 2) and llarp::is_hex(llarp::to_const_span(ip)))
        {
          huint32_t x{};
          llarp::from_hex(ip.begin(), ip.end(), reinterpret_cast<char*>(&x.h));
          gateways.emplace_back(net::ipv4addr_t::from_host(x.h));
        }
      }
    }
    return gateways;
  }

  void
  LinuxRouteManager::AddBlackhole()
  {
    Blackhole(RTM_NEWROUTE, NLM_F_CREATE | NLM_F_EXCL, AF_INET);
    Blackhole(RTM_NEWROUTE, NLM_F_CREATE | NLM_F_EXCL, AF_INET6);
  }

  void
  LinuxRouteManager::DelBlackhole()
  {
    Blackhole(RTM_DELROUTE, 0, AF_INET);
    Blackhole(RTM_DELROUTE, 0, AF_INET6);
  }

  std::shared_ptr<NetworkInterface>
  LinuxPlatform::ObtainInterface(InterfaceInfo info, AbstractRouter*)
  {
    return std::static_pointer_cast<NetworkInterface>(
        std::make_shared<LinuxInterface>(std::move(info)));
  }

  IRouteManager&
  LinuxPlatform::RouteManager()
  {
    return _routeManager;
  }
}  // namespace llarp::vpn
