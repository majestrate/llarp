#include <llarp/handlers/tun_netif.hpp>

#include <llarp/ev/ev.hpp>
#include <llarp/net/ip_range.hpp>
#include <llarp/router/abstractrouter.hpp>
#include <llarp/util/logging.hpp>
#include <llarp/vpn/packet_router.hpp>
#include <llarp/vpn/platform.hpp>

#include <exception>
#include <utility>

namespace llarp::handlers::tun
{
  static auto logcat = log::Cat("tun");

  runtime::Task<void>
  NetIf::RunTunPacketLoop(
      runtime::AsyncGenerator<net::IPPacket> packets,
      std::shared_ptr<vpn::NetworkInterface> netif,
      std::shared_ptr<vpn::PacketRouter> pktRouter,
      std::weak_ptr<void> ownerWeak,
      OnPacketFn onPacket)
  {
    while (auto pkt = co_await packets.next())
    {
      auto self = ownerWeak.lock();
      if (not self)
        co_return;
      pkt->reply_sink = netif;
      onPacket(pktRouter, std::move(*pkt));
    }
  }

  bool
  NetIf::CreateInterface(
      AbstractRouter* router,
      const IPRange& ourRange,
      const std::optional<net::ipv6addr_t>& baseV6Address,
      std::string_view endpointName)
  {
    vpn::InterfaceInfo info;
    info.addrs.emplace_back(ourRange);

    if (baseV6Address)
    {
      IPRange v6range = ourRange;
      v6range.addr = (*baseV6Address) | ourRange.addr;
      log::info(logcat, "{} using v6 range: {}", endpointName, v6range);
      info.addrs.emplace_back(v6range, AF_INET6);
    }

    info.ifname = ifName;
    log::info(logcat, "{} setting up network...", endpointName);

    try
    {
      netIf = router->GetVPNPlatform()->CreateInterface(std::move(info), router);
    }
    catch (std::exception& ex)
    {
      log::error(logcat, "{} failed to set up network interface: {}", endpointName, ex.what());
      return false;
    }

    ifName = netIf->Info().ifname;
    log::info(logcat, "{} got network interface {} fd={}", endpointName, ifName, netIf->PollFD());
    return true;
  }

  void
  NetIf::StartPacketLoop(AbstractRouter* router, std::weak_ptr<void> ownerWeak, OnPacketFn onPacket)
  {
    router->loop()->spawn(RunTunPacketLoop(
        router->loop()->add_network_interface(netIf),
        netIf,
        packetRouter,
        std::move(ownerWeak),
        std::move(onPacket)));
  }

  void
  NetIf::Stop()
  {
    if (netIf)
      netIf->Stop();
  }

  void
  NetIf::FillNotifyParams(
      std::unordered_map<std::string, std::string>& env,
      const net::ipv6addr_t& ourIP,
      const IPRange& ourRange) const
  {
    env.emplace("IP_ADDR", ourIP.ToString());
    env.emplace("IF_ADDR", ourRange.ToString());
    env.emplace("IF_NAME", ifName);
    std::string strictConnect;
    for (const auto& addr : strictConnectAddrs)
      strictConnect += addr.ToString() + " ";
    env.emplace("STRICT_CONNECT_ADDRS", strictConnect);
  }

}  // namespace llarp::handlers::tun
