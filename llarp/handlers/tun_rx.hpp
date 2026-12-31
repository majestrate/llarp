#pragma once

#include <llarp/net/ip.hpp>
#include <llarp/net/ip_packet.hpp>
#include <llarp/service/protocol_type.hpp>
#include <llarp/util/time.hpp>
#include <llarp/util/types.hpp>

#include <cstddef>
#include <cstdint>
#include <functional>
#include <optional>
#include <span>
#include <string_view>
#include <variant>
#include <vector>

namespace llarp
{
  struct RouterID;
}  // namespace llarp

namespace llarp::service
{
  struct Address;
  struct ConvoTag;
}  // namespace llarp::service

namespace llarp::runtime
{
  class Actor;
}  // namespace llarp::runtime

namespace llarp::vpn
{
  class NetworkInterface;
}  // namespace llarp::vpn

namespace llarp::handlers::tun
{
  struct AddressMap;
  struct ExitRouter;

  /// Owns the inbound network-to-TUN packet queue, round-robin drain cursor,
  /// and inbound IP packet validation/rewriting.
  struct RX
  {
    struct WritePacket
    {
      net::ipv6addr_t src{};
      uint64_t seqno{0};
      net::IPPacket pkt;
    };

    std::vector<WritePacket> networkToUserPktQueue;
    size_t networkToUserDrainCursor{0};

    void
    FlushToNetIf(vpn::NetworkInterface* netIf);

    bool
    WriteIPPacket(
        net::IPPacket pkt,
        const net::ipv6addr_t& src,
        const net::ipv6addr_t& dst,
        uint64_t seqno,
        runtime::Actor& actor,
        vpn::NetworkInterface* netIf,
        const std::function<void()>& onTriggerPump);

    bool
    HandleWriteIPPacket(
        std::span<const byte_t> buf,
        const net::ipv6addr_t& src,
        const net::ipv6addr_t& dst,
        uint64_t seqno,
        runtime::Actor& actor,
        vpn::NetworkInterface* netIf,
        const std::function<void()>& onTriggerPump);

    bool
    HandleInboundPacket(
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
        const std::function<void()>& onTriggerPump);

    bool
    HandleInboundPacket(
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
        const std::function<void()>& onTriggerPump);

   private:
    bool
    HandleInboundIPPacket(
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
        const std::function<void()>& onTriggerPump);
  };

}  // namespace llarp::handlers::tun
