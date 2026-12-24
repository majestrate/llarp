#include <llarp/util/alloc.h>
#include <llarp/net/traffic_policy.hpp>
#include <llarp/util/str.hpp>

namespace llarp::net
{
  ProtocolInfo::ProtocolInfo(std::string_view data)
  {
    const auto parts = split(data, "/");
    protocol = ParseIPProtocol(std::string{parts[0]});
    if (parts.size() == 2)
    {
      std::string portStr{parts[1]};
      std::string protoName = IPProtocolName(protocol);
      if (const auto* serv = ::getservbyname(portStr.c_str(), protoName.c_str()))
      {
        port = net::port_t{static_cast<uint16_t>(serv->s_port)};
      }
      else if (const auto portInt = std::stoi(portStr); portInt > 0)
      {
        port = net::port_t::from_host(static_cast<uint16_t>(portInt));
      }
      else
        throw std::invalid_argument{"invalid port in protocol info: " + portStr};
    }
    else
      port = std::nullopt;
  }

  bool
  ProtocolInfo::MatchesPacket(const IPPacket& pkt) const
  {
    if (pkt.Header()->protocol != static_cast<std::underlying_type_t<IPProtocol>>(protocol))
      return false;

    if (not port)
      return true;
    if (const auto maybe = pkt.DstPort())
    {
      return *port == *maybe;
    }
    // we can't tell what the port is but the protocol matches and that's good enough
    return true;
  }

  bool
  TrafficPolicy::AllowsTraffic(const IPPacket& pkt) const
  {
    if (protocols.empty() and ranges.empty())
      return true;

    for (const auto& proto : protocols)
    {
      if (proto.MatchesPacket(pkt))
        return true;
    }
    for (const auto& range : ranges)
    {
      net::ipv6addr_t dst;
      if (pkt.IsV6())
        dst = pkt.dstv6();
      else if (pkt.IsV4())
        dst = pkt.dst4to6();
      else
        return false;
      if (range.Contains(dst))
        return true;
    }
    return false;
  }

  bool
  ProtocolInfo::operator<(const ProtocolInfo& other) const
  {
    const auto h_port = ToHost(port.value_or(port_t{}));
    const auto h_other_port = ToHost(other.port.value_or(port_t{}));
    return std::tie(protocol, h_port) < std::tie(other.protocol, h_other_port);
  }

}  // namespace llarp::net
