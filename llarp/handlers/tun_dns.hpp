#pragma once

#include <llarp/config/config.hpp>
#include <llarp/dns/server.hpp>
#include <llarp/ev/ev.hpp>
#include <llarp/net/ip.hpp>
#include <llarp/net/sock_addr.hpp>
#include <llarp/runtime/task.hpp>
#include <llarp/vpn/platform.hpp>

#include <memory>
#include <optional>
#include <vector>

namespace llarp
{
  struct AbstractRouter;
}  // namespace llarp

namespace llarp::service
{
  struct Context;
  struct Endpoint;
}  // namespace llarp::service

namespace llarp::vpn
{
  class PacketRouter;
}  // namespace llarp::vpn

namespace llarp::handlers
{
  struct TunEndpoint;
}  // namespace llarp::handlers

namespace llarp::handlers::tun
{
  struct AddressMap;

  /// Owns the TUN DNS server, raw DNS interceptor, and .loki/.snode DNS hook resolution.
  struct DNSManager
  {
    std::shared_ptr<dns::Server> dns;
    DnsConfig dnsConfig;
    std::shared_ptr<vpn::I_Packet_IO> rawDNS;

    void
    SetupDNS(
        const std::shared_ptr<TunEndpoint>& tun,
        vpn::PacketRouter& packetRouter,
        AbstractRouter* router,
        const EventLoop_ptr& loop,
        unsigned int interfaceIndex);

    void
    Stop();

    void
    Reset();

    void
    ReconfigureDNS(std::vector<SockAddr> servers);

    bool
    ShouldHookDNSMessage(const dns::Message& msg, const AddressMap& addrMap) const;

    runtime::Task<bool>
    MaybeHookDNS(
        std::shared_ptr<TunEndpoint> tun,
        std::shared_ptr<dns::PacketSource_Base> source,
        const dns::Message& query,
        const SockAddr& to,
        const SockAddr& from,
        const AddressMap& addrMap);

    runtime::Task<void>
    DispatchHookedDNS(
        std::shared_ptr<TunEndpoint> tun, std::shared_ptr<dns::QueryJob> job, dns::Message query);

    runtime::Task<std::optional<dns::Message>>
    HandleHookedDNSMessage(
        std::shared_ptr<TunEndpoint> tun,
        service::Endpoint& endpoint,
        service::Context* context,
        AbstractRouter* router,
        AddressMap& addrMap,
        bool supportsV6,
        llarp_time_t alignmentTimeout,
        dns::Message msg);

    static runtime::Task<void>
    ResetDNSModeOnLoop(EventLoop_ptr loop, AbstractRouter* router);
  };

}  // namespace llarp::handlers::tun
