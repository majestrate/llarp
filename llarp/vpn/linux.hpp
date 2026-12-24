#pragma once

#include <llarp/net/ip_packet.hpp>
#include <llarp/net/ip_range.hpp>
#include <llarp/net/net_int.hpp>
#include <llarp/util/fd.hpp>
#include <llarp/vpn/platform.hpp>

#include <memory>
#include <vector>

namespace llarp
{
  struct AbstractRouter;
}  // namespace llarp

namespace llarp::vpn
{
  class LinuxInterface : public NetworkInterface
  {
    std::unique_ptr<util::FD> m_FD;

   public:
    explicit LinuxInterface(InterfaceInfo info);

    ~LinuxInterface() override = default;

    int
    PollFD() const override;

    net::IPPacket
    ReadNextPacket() override;

    bool
    WritePacket(net::IPPacket pkt) override;
  };

  class LinuxRouteManager : public IRouteManager
  {
    const util::FD m_FD;

    enum class GatewayMode
    {
      eFirstHop,
      eLowerDefault,
      eUpperDefault
    };

    struct NLRequest;
    struct _inet_addr;

    void
    Blackhole(int cmd, int flags, int af) const;

    void
    Route(
        int cmd,
        int flags,
        const _inet_addr& dst,
        const _inet_addr& gw,
        GatewayMode mode,
        unsigned int if_idx) const;

    void
    DefaultRouteViaInterface(NetworkInterface& vpn, int cmd, int flags);

    void
    RouteViaInterface(int cmd, int flags, NetworkInterface& vpn, IPRange range);

    void
    Route(int cmd, int flags, net::ipaddr_t ip, net::ipaddr_t gateway);

   public:
    LinuxRouteManager();

    ~LinuxRouteManager() override = default;

    void
    AddRoute(net::ipaddr_t ip, net::ipaddr_t gateway) override;

    void
    DelRoute(net::ipaddr_t ip, net::ipaddr_t gateway) override;

    void
    AddDefaultRouteViaInterface(NetworkInterface& vpn) override;

    void
    DelDefaultRouteViaInterface(NetworkInterface& vpn) override;

    void
    AddRouteViaInterface(NetworkInterface& vpn, IPRange range) override;

    void
    DelRouteViaInterface(NetworkInterface& vpn, IPRange range) override;

    std::vector<net::ipaddr_t>
    GetGatewaysNotOnInterface(NetworkInterface& vpn) override;

    void
    AddBlackhole() override;

    void
    DelBlackhole() override;
  };

  class LinuxPlatform : public Platform
  {
    LinuxRouteManager _routeManager{};

   public:
    std::shared_ptr<NetworkInterface>
    ObtainInterface(InterfaceInfo info, AbstractRouter*) override;

    IRouteManager&
    RouteManager() override;
  };

}  // namespace llarp::vpn
