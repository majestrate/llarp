#include <mocks/mock_route_manager.hpp>

namespace mocks
{
  void
  MockRouteManager::AddRoute(llarp::net::ipaddr_t ip, llarp::net::ipaddr_t gateway)
  {
    added_routes.emplace_back(ip, gateway);
  }

  void
  MockRouteManager::DelRoute(llarp::net::ipaddr_t ip, llarp::net::ipaddr_t gateway)
  {
    deleted_routes.emplace_back(ip, gateway);
  }

  void
  MockRouteManager::AddDefaultRouteViaInterface(llarp::vpn::NetworkInterface&)
  {
    ++added_default_routes;
  }

  void
  MockRouteManager::DelDefaultRouteViaInterface(llarp::vpn::NetworkInterface&)
  {
    ++deleted_default_routes;
  }

  void
  MockRouteManager::AddRouteViaInterface(llarp::vpn::NetworkInterface&, llarp::IPRange range)
  {
    added_iface_routes.push_back(range);
  }

  void
  MockRouteManager::DelRouteViaInterface(llarp::vpn::NetworkInterface&, llarp::IPRange range)
  {
    deleted_iface_routes.push_back(range);
  }

  std::vector<llarp::net::ipaddr_t>
  MockRouteManager::GetGatewaysNotOnInterface(llarp::vpn::NetworkInterface&)
  {
    return gateways;
  }

  llarp::runtime::Task<bool>
  MockPacketSink::WritePackets(std::span<const std::span<const byte_t>> packets)
  {
    for (const auto& pkt : packets)
      written_packets.emplace_back(pkt.begin(), pkt.end());
    co_return write_result;
  }
}  // namespace mocks
