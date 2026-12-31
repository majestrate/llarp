#pragma once

#include <llarp/net/ip_packet.hpp>
#include <llarp/net/sock_addr.hpp>
#include <llarp/runtime/task.hpp>

#include <functional>
#include <memory>
#include <optional>
#include <string>
#include <string_view>
#include <unordered_map>
#include <vector>

namespace llarp
{
  struct AbstractRouter;
  struct IPRange;
}  // namespace llarp

namespace llarp::vpn
{
  class NetworkInterface;
  class PacketRouter;
}  // namespace llarp::vpn

namespace llarp::handlers::tun
{
  /// Owns the VPN/TUN network interface, packet router, interface name,
  /// strict-connect addresses, and read-loop lifecycle.
  struct NetIf
  {
    using OnPacketFn = std::function<void(std::shared_ptr<vpn::PacketRouter>, net::IPPacket)>;

    std::shared_ptr<vpn::NetworkInterface> netIf;
    std::shared_ptr<vpn::PacketRouter> packetRouter;
    std::string ifName;
    std::vector<SockAddr> strictConnectAddrs;
    bool useV6 = false;

    bool
    CreateInterface(
        AbstractRouter* router,
        const IPRange& ourRange,
        const std::optional<net::ipv6addr_t>& baseV6Address,
        std::string_view endpointName);

    void
    StartPacketLoop(AbstractRouter* router, std::weak_ptr<void> ownerWeak, OnPacketFn onPacket);

    void
    Stop();

    void
    FillNotifyParams(
        std::unordered_map<std::string, std::string>& env,
        const net::ipv6addr_t& ourIP,
        const IPRange& ourRange) const;

   private:
    static runtime::Task<void>
    RunTunPacketLoop(
        runtime::AsyncGenerator<net::IPPacket> packets,
        std::shared_ptr<vpn::NetworkInterface> netif,
        std::shared_ptr<vpn::PacketRouter> pktRouter,
        std::weak_ptr<void> ownerWeak,
        OnPacketFn onPacket);
  };

}  // namespace llarp::handlers::tun
