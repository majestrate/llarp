#pragma once

#include <llarp/dns/server.hpp>
#include <llarp/ev/ev.hpp>
#include <llarp/net/ip.hpp>
#include <llarp/net/ip_packet.hpp>
#include <llarp/net/net.hpp>
#include <llarp/service/endpoint.hpp>
#include <llarp/service/protocol_type.hpp>
#include <llarp/util/priority_queue.hpp>
#include <llarp/util/thread/threading.hpp>
#include <llarp/vpn/packet_router.hpp>
#include <llarp/vpn/platform.hpp>

#include <future>
#include <type_traits>
#include <variant>

namespace llarp::handlers
{
  struct TunEndpoint : public service::Endpoint,
                       public dns::Resolver_Base,
                       public std::enable_shared_from_this<TunEndpoint>
  {
    TunEndpoint(AbstractRouter* r, llarp::service::Context* parent);
    ~TunEndpoint() override;

    vpn::NetworkInterface*
    GetVPNInterface() override
    {
      return m_NetIf.get();
    }

    int
    Rank() const override
    {
      return 0;
    }

    std::string_view
    ResolverName() const override
    {
      return "lokinet";
    }

    runtime::Task<bool>
    MaybeHookDNS(
        std::shared_ptr<dns::PacketSource_Base> source,
        const dns::Message& query,
        const SockAddr& to,
        const SockAddr& from) override;

    path::PathSet_ptr
    GetSelf() override
    {
      return shared_from_this();
    }

    std::weak_ptr<path::PathSet>
    GetWeak() override
    {
      return weak_from_this();
    }

    void
    Thaw() override;

    // Reconfigures DNS servers and restarts the forwarder with the new servers.
    void
    ReconfigureDNS(std::vector<SockAddr> servers);

    bool
    Configure(const NetworkConfig& conf, const DnsConfig& dnsConf) override;

    void SendPacketToRemote(std::span<const byte_t>, service::ProtocolType) override{};

    std::string
    GetIfName() const override;

    runtime::Task<void>
    Tick(llarp_time_t now) override;

    std::unordered_map<std::string, std::string>
    NotifyParams() const override;

    bool
    SupportsV6() const override;

    bool
    ShouldHookDNSMessage(const dns::Message& msg) const;

    runtime::Task<std::optional<dns::Message>>
    HandleHookedDNSMessage(dns::Message query);

    void
    TickTun(llarp_time_t now);

    bool
    MapAddress(const service::Address& remote, net::ipv6addr_t ip, bool SNode);

    bool
    Start() override;

    bool
    Stop() override;

    bool
    IsSNode() const;

    /// set up tun interface, blocking
    bool
    SetupTun();

    void
    SetupDNS();

    /// overrides Endpoint
    std::shared_ptr<dns::Server>
    DNS() const override
    {
      return m_DNS;
    };

    /// overrides Endpoint
    bool
    SetupNetworking() override;

    /// overrides Endpoint
    bool
    HandleInboundPacket(
        const service::ConvoTag tag,
        std::span<const byte_t> pkt,
        service::ProtocolType t,
        uint64_t seqno) override;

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
    GetIfAddr() const override;

    /// we have an interface addr
    bool
    HasIfAddr() const override
    {
      return true;
    }

    bool
    HasLocalIP(const net::ipv6addr_t& ip) const;

    std::optional<net::TrafficPolicy>
    GetExitPolicy() const override
    {
      return m_TrafficPolicy;
    }

    std::set<IPRange>
    GetOwnedRanges() const override
    {
      return m_OwnedRanges;
    }

    llarp_time_t
    PathAlignmentTimeout() const override
    {
      return m_PathAlignmentTimeout;
    }

    /// ip packet against any exit policies we have
    /// returns false if this traffic is disallowed by any of those policies
    /// returns true otherwise
    bool
    ShouldAllowTraffic(const net::IPPacket& pkt) const;

    /// get a key for ip address
    std::optional<std::variant<service::Address, RouterID>>
    ObtainAddrForIP(net::ipv6addr_t ip) const override;

    bool
    HasAddress(const AlignedBuffer<32>& addr) const
    {
      return m_AddrToIP.find(addr) != m_AddrToIP.end();
    }

    /// get ip address for key unconditionally
    net::ipv6addr_t
    ObtainIPForAddr(std::variant<service::Address, RouterID> addr) override;

    void
    ResetInternalState() override;

   protected:
    struct WritePacket
    {
      uint64_t seqno;
      net::IPPacket pkt;

      bool
      operator>(const WritePacket& other) const
      {
        return seqno > other.seqno;
      }
    };

    /// queue for sending packets to user from network
    util::descending_priority_queue<WritePacket> m_NetworkToUserPktQueue;

    runtime::Task<void>
    Pump(llarp_time_t now) override;

    /// return true if we have a remote loki address for this ip address
    bool
    HasRemoteForIP(net::ipv6addr_t ipv4) const;

    /// mark this address as active
    void
    MarkIPActive(net::ipv6addr_t ip);

    /// mark this address as active forever
    void
    MarkIPActiveForever(net::ipv6addr_t ip);

    /// flush writing ip packets to interface
    void
    FlushWrite();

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
  };

}  // namespace llarp::handlers
