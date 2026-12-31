#include <llarp/handlers/tun_rx.hpp>

#include <llarp/handlers/tun_addr_map.hpp>
#include <llarp/handlers/tun_exit.hpp>
#include <llarp/router_id.hpp>
#include <llarp/runtime/actor.hpp>
#include <llarp/service/address.hpp>
#include <llarp/service/convotag.hpp>
#include <llarp/util/fair_queue.hpp>
#include <llarp/util/logging.hpp>
#include <llarp/vpn/platform.hpp>

#include <utility>

namespace llarp::handlers::tun
{
  static auto logcat = log::Cat("tun");

  void
  RX::FlushToNetIf(vpn::NetworkInterface* netIf)
  {
    if (networkToUserPktQueue.empty() or not netIf)
      return;

    auto queued = std::exchange(networkToUserPktQueue, {});
    for (auto& write : util::OrderRoundRobinByFlow(
             std::move(queued),
             networkToUserDrainCursor,
             [](const WritePacket& w) { return w.src; },
             [](const WritePacket& a, const WritePacket& b) { return a.seqno < b.seqno; },
             [](const net::ipv6addr_t& a, const net::ipv6addr_t& b) { return a.n < b.n; }))
    {
      netIf->WritePacket(std::move(write.pkt));
    }
  }

  bool
  RX::WriteIPPacket(
      net::IPPacket pkt,
      const net::ipv6addr_t& src,
      const net::ipv6addr_t& dst,
      uint64_t seqno,
      runtime::Actor& actor,
      vpn::NetworkInterface* netIf,
      const std::function<void()>& onTriggerPump)
  {
    if (pkt.IsV4())
      pkt.UpdateIPv4Address(net::TruncateV6(src), net::TruncateV6(dst));
    else if (pkt.IsV6())
      pkt.UpdateIPv6Address(src, dst);

    if (actor.on_actor() and netIf and networkToUserPktQueue.empty())
    {
      netIf->WritePacket(pkt);
      return true;
    }
    networkToUserPktQueue.push_back(WritePacket{.src = src, .seqno = seqno, .pkt = std::move(pkt)});
    onTriggerPump();
    return true;
  }

  bool
  RX::HandleWriteIPPacket(
      std::span<const byte_t> buf,
      const net::ipv6addr_t& src,
      const net::ipv6addr_t& dst,
      uint64_t seqno,
      runtime::Actor& actor,
      vpn::NetworkInterface* netIf,
      const std::function<void()>& onTriggerPump)
  {
    net::IPPacket pkt;
    if (not pkt.Load(buf))
      return false;
    return WriteIPPacket(std::move(pkt), src, dst, seqno, actor, netIf, onTriggerPump);
  }

  bool
  RX::HandleInboundPacket(
      const service::ConvoTag& tag,
      std::span<const byte_t> buf,
      service::ProtocolType t,
      uint64_t seqno,
      bool exitEnabled,
      AddressMap& addrMap,
      const ExitRouter& exitRouter,
      llarp_time_t now,
      std::string_view endpointName,
      const std::optional<std::variant<service::Address, RouterID>>& remoteAddr,
      runtime::Actor& actor,
      vpn::NetworkInterface* netIf,
      const std::function<void()>& onTriggerPump)
  {
    log::trace(logcat, "Inbound {} packet ({}B) on convo {}", t, buf.size(), tag);
    if (t == service::ProtocolType::QUIC)
      return false;
    if (t != service::ProtocolType::TrafficV4 and t != service::ProtocolType::TrafficV6
        and t != service::ProtocolType::Exit)
      return false;
    net::IPPacket pkt;
    if (not pkt.Load(buf))
      return false;
    return HandleInboundIPPacket(
        std::move(pkt),
        t,
        seqno,
        exitEnabled,
        addrMap,
        exitRouter,
        now,
        endpointName,
        remoteAddr,
        actor,
        netIf,
        onTriggerPump);
  }

  bool
  RX::HandleInboundPacket(
      const service::ConvoTag& tag,
      std::vector<byte_t>&& buf,
      service::ProtocolType t,
      uint64_t seqno,
      bool exitEnabled,
      AddressMap& addrMap,
      const ExitRouter& exitRouter,
      llarp_time_t now,
      std::string_view endpointName,
      const std::optional<std::variant<service::Address, RouterID>>& remoteAddr,
      runtime::Actor& actor,
      vpn::NetworkInterface* netIf,
      const std::function<void()>& onTriggerPump)
  {
    log::trace(logcat, "Inbound {} packet ({}B) on convo {}", t, buf.size(), tag);
    if (t == service::ProtocolType::QUIC)
      return false;
    if (t != service::ProtocolType::TrafficV4 and t != service::ProtocolType::TrafficV6
        and t != service::ProtocolType::Exit)
      return false;
    net::IPPacket pkt{std::move(buf)};
    if (pkt.empty())
      return false;
    return HandleInboundIPPacket(
        std::move(pkt),
        t,
        seqno,
        exitEnabled,
        addrMap,
        exitRouter,
        now,
        endpointName,
        remoteAddr,
        actor,
        netIf,
        onTriggerPump);
  }

  bool
  RX::HandleInboundIPPacket(
      net::IPPacket pkt,
      service::ProtocolType t,
      uint64_t seqno,
      bool exitEnabled,
      AddressMap& addrMap,
      const ExitRouter& exitRouter,
      llarp_time_t now,
      std::string_view endpointName,
      const std::optional<std::variant<service::Address, RouterID>>& remoteAddr,
      runtime::Actor& actor,
      vpn::NetworkInterface* netIf,
      const std::function<void()>& onTriggerPump)
  {
    if (not remoteAddr)
      return false;
    const auto& addr = *remoteAddr;
    net::ipv6addr_t src{}, dst{};

    if (exitEnabled)
    {
      if (not exitRouter.ShouldAllowTraffic(pkt))
        return false;

      src = addrMap.ObtainIPForAddr(addr, now, endpointName);
      if (t == service::ProtocolType::Exit)
      {
        if (pkt.IsV4())
          dst = pkt.dst4to6();
        else if (pkt.IsV6())
        {
          dst = pkt.dstv6();
          src = pkt.srcv6();
        }
      }
      else
      {
        dst = addrMap.ourIP;
      }
    }
    else if (t == service::ProtocolType::Exit)
    {
      if (pkt.IsV4())
      {
        dst = addrMap.ourIP;
        src = pkt.src4to6();
      }
      else if (pkt.IsV6())
      {
        dst = addrMap.ourIPv6;
        src = pkt.srcv6();
      }
      const auto* ptr = std::get_if<service::Address>(&addr);
      if (not ptr)
        return false;
      if (not exitRouter.MatchesInboundExit(src, *ptr))
        return false;
    }
    else
    {
      src = addrMap.ObtainIPForAddr(addr, now, endpointName);
      dst = addrMap.ourIP;
    }
    WriteIPPacket(std::move(pkt), src, dst, seqno, actor, netIf, onTriggerPump);
    return true;
  }

}  // namespace llarp::handlers::tun
