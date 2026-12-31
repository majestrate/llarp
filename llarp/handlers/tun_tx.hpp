#pragma once

#include <llarp/net/ip.hpp>
#include <llarp/net/ip_packet.hpp>
#include <llarp/router_id.hpp>
#include <llarp/runtime/task.hpp>
#include <llarp/service/address.hpp>
#include <llarp/service/convotag.hpp>
#include <llarp/service/protocol_type.hpp>
#include <llarp/util/thread/queue.hpp>
#include <llarp/util/time.hpp>
#include <llarp/util/types.hpp>

#include <atomic>
#include <cstddef>
#include <deque>
#include <functional>
#include <memory>
#include <optional>
#include <span>
#include <string>
#include <unordered_map>
#include <variant>
#include <vector>

namespace llarp::runtime
{
  class Actor;
}  // namespace llarp::runtime

namespace llarp::service
{
  struct Endpoint;
  struct OutboundContext;
}  // namespace llarp::service

namespace llarp::vpn
{
  class PacketRouter;
}  // namespace llarp::vpn

namespace llarp::handlers::tun
{
  struct AddressMap;

  /// Owns outbound TUN packet queues, lock-free user-packet drain coalescing,
  /// and async exit/ensure send state machines.
  struct TX
  {
    struct PendingExitSend
    {
      std::deque<net::IPPacket> packets;
      bool bringRoutePokerUp = false;
    };

    struct PendingEnsureSend
    {
      net::IPPacket pkt;
      service::ProtocolType type{};
      net::ipv6addr_t dst{};
    };

    struct Callbacks
    {
      std::function<std::string()> name;
      std::function<llarp_time_t()> alignmentTimeout;
      std::function<std::optional<service::Address>(const net::ipv6addr_t&)> obtainExitAddress;
      std::function<void(std::span<const byte_t>, const net::ipv6addr_t&, const net::ipv6addr_t&)>
          writeICMPUnreachable;
      std::function<bool(service::ConvoTag, std::vector<byte_t>&, service::ProtocolType)>
          sendToOrQueue;
      std::function<void(const net::ipv6addr_t&)> markIPActive;
    };

    static constexpr size_t MaxPendingPacketsPerDest = 256;

    thread::Queue<net::IPPacket> pendingUserPackets{1024};
    std::atomic<bool> userPacketDrainScheduled{false};
    std::unordered_map<service::Address, PendingExitSend> pendingExitSends;
    std::unordered_map<std::variant<service::Address, RouterID>, std::deque<PendingEnsureSend>>
        pendingEnsureSends;

    void
    QueueIPPacket(
        runtime::Actor& actor,
        std::weak_ptr<void> ownerWeak,
        std::shared_ptr<vpn::PacketRouter> pktRouter,
        net::IPPacket pkt);

    void
    HandleGotUserPacket(
        net::IPPacket pkt,
        service::Endpoint& endpoint,
        AddressMap& addrMap,
        std::weak_ptr<void> ownerWeak,
        const Callbacks& callbacks);

   private:
    runtime::Task<void>
    DrainUserPacketsAsync(
        runtime::Actor& actor,
        std::shared_ptr<void> ownerKeepalive,
        std::shared_ptr<vpn::PacketRouter> pktRouter);

    runtime::Task<void>
    SendPacketToExitAsync(
        service::Address addr,
        service::Endpoint& endpoint,
        std::shared_ptr<void> ownerKeepalive,
        llarp_time_t timeout);

    runtime::Task<void>
    EnsureAndSendPacketAsync(
        std::variant<service::Address, RouterID> to,
        service::Endpoint& endpoint,
        std::shared_ptr<void> ownerKeepalive,
        Callbacks callbacks);
  };

}  // namespace llarp::handlers::tun
