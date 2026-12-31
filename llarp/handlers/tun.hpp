#pragma once

#include <llarp/config/config.hpp>
#include <llarp/dns/server.hpp>
#include <llarp/endpoint_base.hpp>
#include <llarp/ev/ev.hpp>
#include <llarp/net/ip.hpp>
#include <llarp/net/ip_packet.hpp>
#include <llarp/net/net.hpp>
#include <llarp/net/ip_range.hpp>
#include <llarp/net/traffic_policy.hpp>
#include <llarp/service/address.hpp>
#include <llarp/service/convotag.hpp>
#include <llarp/service/protocol_type.hpp>
#include <llarp/util/priority_queue.hpp>
#include <llarp/util/thread/threading.hpp>
#include <llarp/vpn/packet_router.hpp>
#include <llarp/vpn/platform.hpp>

#include <atomic>
#include <deque>
#include <functional>
#include <future>
#include <memory>
#include <optional>
#include <set>
#include <span>
#include <string>
#include <type_traits>
#include <unordered_map>
#include <unordered_set>
#include <variant>
#include <vector>

namespace llarp::service
{
  struct Context;
  struct Endpoint;
}  // namespace llarp::service

namespace llarp::handlers
{
  struct TunEndpoint : public dns::Resolver_Base, public std::enable_shared_from_this<TunEndpoint>
  {
    static std::shared_ptr<TunEndpoint>
    Create(AbstractRouter* r, llarp::service::Context* parent);

    TunEndpoint(AbstractRouter* r, llarp::service::Context* parent);
    ~TunEndpoint() override;

    void
    AttachEndpoint();

    const std::shared_ptr<service::Endpoint>&
    GetEndpoint() const;

    std::shared_ptr<EndpointBase>
    GetEndpointBase() const;

    runtime::Actor&
    actor();

    AbstractRouter*
    Router();

    const EventLoop_ptr&
    Loop();

    std::string
    Name() const;

    virtual bool
    SendToOrQueue(service::ConvoTag tag, std::span<const byte_t> payload, service::ProtocolType t);

    virtual bool
    SendToOrQueue(service::ConvoTag tag, std::vector<byte_t>& payload, service::ProtocolType t);

    bool
    HasInboundConvo(const service::Address& addr) const;

    void
    MarkAddressOutbound(EndpointBase::AddressVariant_t addr);

    std::optional<service::ConvoTag>
    GetBestConvoTagFor(EndpointBase::AddressVariant_t addr) const;

    vpn::NetworkInterface*
    GetVPNInterface();

    int
    Rank() const override;

    std::string_view
    ResolverName() const override;

    runtime::Task<bool>
    MaybeHookDNS(
        std::shared_ptr<dns::PacketSource_Base> source,
        const dns::Message& query,
        const SockAddr& to,
        const SockAddr& from) override;

    std::shared_ptr<void>
    GetOwnerSelf();

    std::weak_ptr<void>
    GetOwnerWeak();

    void
    Thaw();

    // Reconfigures DNS servers and restarts the forwarder with the new servers.
    void
    ReconfigureDNS(std::vector<SockAddr> servers);

    bool
    Configure(const NetworkConfig& conf, const DnsConfig& dnsConf);

    void SendPacketToRemote(std::span<const byte_t>, service::ProtocolType);

    std::string
    GetIfName() const;

    runtime::Task<void>
    Tick(llarp_time_t now);

    std::unordered_map<std::string, std::string>
    NotifyParams() const;

    bool
    SupportsV6() const;

    bool
    ShouldHookDNSMessage(const dns::Message& msg) const;

    runtime::Task<std::optional<dns::Message>>
    HandleHookedDNSMessage(dns::Message query);

    bool
    MapAddress(const service::Address& remote, net::ipv6addr_t ip, bool SNode);

    bool
    Start();

    bool
    Stop();

    bool
    IsSNode() const;

    /// set up tun interface, blocking
    bool
    SetupTun();

    void
    SetupDNS();

    std::shared_ptr<dns::Server>
    DNS() const;

    bool
    SetupNetworking();

    bool
    HandleInboundPacket(
        const service::ConvoTag tag,
        std::span<const byte_t> pkt,
        service::ProtocolType t,
        uint64_t seqno);

    bool
    HandleInboundPacket(
        const service::ConvoTag tag,
        std::vector<byte_t>&& pkt,
        service::ProtocolType t,
        uint64_t seqno);

    /// handle inbound traffic
    bool
    HandleWriteIPPacket(
        std::span<const byte_t> buf, net::ipv6addr_t src, net::ipv6addr_t dst, uint64_t seqno);

    /// handle inbound traffic with an already-parsed IPPacket (avoids duplicate copy)
    bool
    WriteIPPacket(net::IPPacket pkt, net::ipv6addr_t src, net::ipv6addr_t dst, uint64_t seqno);

    /// we got a packet from the user
    void
    HandleGotUserPacket(llarp::net::IPPacket pkt);

    /// get the local interface's address
    net::ipv6addr_t
    GetIfAddr() const;

    /// we have an interface addr
    bool
    HasIfAddr() const;

    bool
    HasLocalIP(const net::ipv6addr_t& ip) const;

    std::optional<net::TrafficPolicy>
    GetExitPolicy() const;

    std::set<IPRange>
    GetOwnedRanges() const;

    llarp_time_t
    PathAlignmentTimeout() const;

    /// ip packet against any exit policies we have
    /// returns false if this traffic is disallowed by any of those policies
    /// returns true otherwise
    bool
    ShouldAllowTraffic(const net::IPPacket& pkt) const;

    /// get a key for ip address
    std::optional<std::variant<service::Address, RouterID>>
    ObtainAddrForIP(net::ipv6addr_t ip) const;

    bool
    HasAddress(const AlignedBuffer<32>& addr) const;

    /// get ip address for key unconditionally
    net::ipv6addr_t
    ObtainIPForAddr(std::variant<service::Address, RouterID> addr);

    void
    ResetInternalState();

    runtime::Task<void>
    Pump(llarp_time_t now);

   protected:
    struct WritePacket
    {
      net::ipv6addr_t src{};
      uint64_t seqno{0};
      net::IPPacket pkt;
    };

    /// queue for sending packets to user from network (drained round-robin per source IP)
    std::vector<WritePacket> m_NetworkToUserPktQueue;
    size_t m_NetworkToUserDrainCursor{0};

    void
    FlushNetworkToUserPktQueue();

    /// return true if we have a remote loki address for this ip address
    bool
    HasRemoteForIP(net::ipv6addr_t ipv4) const;

    /// mark this address as active
    void
    MarkIPActive(net::ipv6addr_t ip);

    /// mark this address as active forever
    void
    MarkIPActiveForever(net::ipv6addr_t ip);

    /// maps ip to key
    std::unordered_map<net::ipv6addr_t, AlignedBuffer<32>> m_IPToAddr;
    /// maps key to ip
    std::unordered_map<AlignedBuffer<32>, net::ipv6addr_t> m_AddrToIP;

    /// maps key to true if key is a service node, maps key to false if key is
    /// a hidden service
    std::unordered_map<AlignedBuffer<32>, bool> m_SNodes;

    /// maps ip address to an exit endpoint, useful when we have multiple exits on a range
    std::unordered_map<net::ipv6addr_t, service::Address> m_ExitIPToExitAddress;

   private:
    bool
    HandleInboundIPPacket(
        const service::ConvoTag tag, net::IPPacket pkt, service::ProtocolType t, uint64_t seqno);

    /// given an ip address that is not mapped locally find the address it shall be forwarded to
    /// optionally provide a custom selection strategy, if none is provided it will choose a
    /// random entry from the available choices
    /// return std::nullopt if we cannot route this address to an exit
    std::optional<service::Address>
    ObtainExitAddressFor(
        net::ipv6addr_t ip,
        std::function<service::Address(std::unordered_set<service::Address>)> exitSelectionStrat =
            nullptr);

    template <typename Addr_t, typename Endpoint_t>
    void
    PopulateDNSReply(Addr_t addr, Endpoint_t ctx, dns::Message& query, bool sendIPv6)
    {
      if (ctx)
      {
        auto ip = ObtainIPForAddr(addr);
        query.answers.clear();
        query.AddINReply(net::ToHost(ip), sendIPv6);
      }
      else
        query.AddNXReply();
    }

    struct PendingExitSend
    {
      std::deque<net::IPPacket> packets;
      bool bringRoutePokerUp = false;
    };

    struct PendingEnsureSend
    {
      net::IPPacket pkt;
      service::ProtocolType type;
      net::ipv6addr_t dst;
    };

    static constexpr size_t MaxPendingPacketsPerDest = 256;

    static runtime::Task<void>
    RunTunPacketLoop(
        runtime::AsyncGenerator<net::IPPacket> packets,
        std::shared_ptr<vpn::NetworkInterface> netif,
        std::shared_ptr<vpn::PacketRouter> pkt_router,
        std::weak_ptr<TunEndpoint> weak_self);

    static runtime::Task<void>
    ResetDNSModeOnLoop(EventLoop_ptr loop, AbstractRouter* router);

    runtime::Task<void>
    DispatchHookedDNS(std::shared_ptr<dns::QueryJob> job, dns::Message query);

    runtime::Task<void>
    SendPacketToExitAsync(service::Address addr);

    runtime::Task<void>
    EnsureAndSendPacketAsync(std::variant<service::Address, RouterID> to);

    /// our ip address
    net::ipv6addr_t m_OurIP;
    /// our network interface's ipv6 address
    net::ipv6addr_t m_OurIPv6;
    /// how long to wait for path alignment
    llarp_time_t m_PathAlignmentTimeout;

    thread::Queue<net::IPPacket> m_PendingUserPackets{1024};

    std::unordered_map<service::Address, PendingExitSend> m_PendingExitSends;
    std::unordered_map<std::variant<service::Address, RouterID>, std::deque<PendingEnsureSend>>
        m_PendingEnsureSends;

    /// dns subsystem for this endpoint
    std::shared_ptr<dns::Server> m_DNS;

    DnsConfig m_DnsConfig;

    /// maps ip address to timestamp last active
    std::unordered_map<net::ipv6addr_t, llarp_time_t> m_IPActivity;

    /// next ip address to allocate (host byte order)
    huint128_t m_NextIP;
    /// highest ip address to allocate
    net::ipv6addr_t m_MaxIP;
    /// our ip range we are using
    llarp::IPRange m_OurRange;
    /// list of strict connect addresses for hooks
    std::vector<SockAddr> m_StrictConnectAddrs;
    std::string m_IfName;

    std::optional<net::ipv6addr_t> m_BaseV6Address;

    std::shared_ptr<vpn::NetworkInterface> m_NetIf;

    std::shared_ptr<vpn::PacketRouter> m_PacketRouter;

    void
    QueueIPPacket(std::shared_ptr<vpn::PacketRouter> pkt_router, net::IPPacket pkt);

    runtime::Task<void>
    DrainUserPacketsAsync(std::shared_ptr<vpn::PacketRouter> pkt_router);

    std::optional<net::TrafficPolicy> m_TrafficPolicy;
    /// ranges we advetise as reachable
    std::set<IPRange> m_OwnedRanges;

    /// a file to load / store the ephemeral address map to
    std::optional<fs::path> m_PersistAddrMapFile;

    /// for raw packet dns
    std::shared_ptr<vpn::I_Packet_IO> m_RawDNS;

    /// use v6?
    bool m_UseV6;
    std::atomic<bool> m_UserPacketDrainScheduled{false};

   protected:
    std::shared_ptr<service::Endpoint> m_Endpoint;
    AbstractRouter* const m_router;
    service::Context* const m_Context;
  };

}  // namespace llarp::handlers
