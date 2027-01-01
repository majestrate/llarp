#pragma once

#include <llarp/vpn/i_packet_sink.hpp>
#include <llarp/vpn/platform.hpp>

#include <utility>
#include <vector>

namespace mocks
{
  struct MockRouteManager : public llarp::vpn::IRouteManager
  {
    std::vector<std::pair<llarp::net::ipaddr_t, llarp::net::ipaddr_t>> added_routes;
    std::vector<std::pair<llarp::net::ipaddr_t, llarp::net::ipaddr_t>> deleted_routes;
    std::vector<llarp::IPRange> added_iface_routes;
    std::vector<llarp::IPRange> deleted_iface_routes;
    std::vector<llarp::net::ipaddr_t> gateways;
    size_t added_default_routes{0};
    size_t deleted_default_routes{0};

    void
    AddRoute(llarp::net::ipaddr_t ip, llarp::net::ipaddr_t gateway) override;

    void
    DelRoute(llarp::net::ipaddr_t ip, llarp::net::ipaddr_t gateway) override;

    void
    AddDefaultRouteViaInterface(llarp::vpn::NetworkInterface& vpn) override;

    void
    DelDefaultRouteViaInterface(llarp::vpn::NetworkInterface& vpn) override;

    void
    AddRouteViaInterface(llarp::vpn::NetworkInterface& vpn, llarp::IPRange range) override;

    void
    DelRouteViaInterface(llarp::vpn::NetworkInterface& vpn, llarp::IPRange range) override;

    std::vector<llarp::net::ipaddr_t>
    GetGatewaysNotOnInterface(llarp::vpn::NetworkInterface& vpn) override;
  };

  struct MockPacketSink : public llarp::vpn::IPacketSink
  {
    bool write_result{true};
    std::vector<std::vector<byte_t>> written_packets;

    llarp::runtime::Task<bool>
    WritePackets(std::span<const std::span<const byte_t>> packets) override;
  };
}  // namespace mocks
