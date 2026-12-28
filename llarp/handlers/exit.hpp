#pragma once

#include <llarp/exit/endpoint.hpp>
#include <llarp/exit/policy.hpp>
#include <llarp/exit/session.hpp>
#include <llarp/handlers/tun.hpp>
#include <llarp/dns/server.hpp>
#include <llarp/net/traffic_policy.hpp>
#include <optional>
#include <unordered_map>
#include <vector>

namespace llarp
{
  struct AbstractRouter;
}  // namespace llarp

namespace llarp::handlers
{
  struct ExitEndpoint : public dns::Resolver_Base, public EndpointBase
  {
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

    ExitEndpoint(std::string name, AbstractRouter* r);
    ~ExitEndpoint() override;

    std::optional<AddressVariant_t>
    GetEndpointWithConvoTag(service::ConvoTag tag) const override;

    std::optional<service::ConvoTag>
    GetBestConvoTagFor(AddressVariant_t addr) const override;

    runtime::Task<std::optional<service::ConvoTag>>
    EnsurePathTo(AddressVariant_t addr, llarp_time_t timeout) override;

    runtime::Task<std::optional<AddressVariant_t>>
    LookupNameAsync(std::string name) override;

    const EventLoop_ptr&
    Loop() override;

    std::unordered_set<EndpointBase::AddressVariant_t>
    AllRemoteEndpoints() const override;

    void
    SRVRecordsChanged() override;

    void MarkAddressOutbound(AddressVariant_t) override;

    bool
    SendToOrQueue(
        service::ConvoTag tag, std::span<const byte_t> payload, service::ProtocolType t) override;

    runtime::Task<void>
    Tick(llarp_time_t now);

    void
    Configure(const NetworkConfig& networkConfig, const DnsConfig& dnsConfig);

    std::string
    Name() const;

    bool
    VisitEndpointsFor(const PubKey& pk, std::function<bool(exit::Endpoint* const)> visit) const;

    bool
    SupportsV6() const;

    bool
    ShouldHookDNSMessage(const dns::Message& msg) const;

    runtime::Task<std::optional<dns::Message>>
    HandleHookedDNSMessage(dns::Message msg);

    runtime::Task<std::vector<dns::SRVData>>
    LookupServiceAsync(std::string name, std::string service) override;

    bool
    AllocateNewExit(
        const PubKey pk,
        const PathID_t& path,
        bool permitInternet,
        std::vector<exit::Policy> blacklist = {},
        std::vector<exit::Policy> whitelist = {});

    exit::Endpoint*
    FindEndpointByPath(const PathID_t& path);

    bool
    UpdateEndpointPath(const PubKey& remote, const PathID_t& next);

    /// handle ip packet from outside
    void
    OnInetPacket(net::IPPacket buf);

    AbstractRouter*
    GetRouter();

    llarp_time_t
    Now() const;

    template <typename Stats>
    void
    CalculateTrafficStats(Stats& stats)
    {
      for (auto& [pubkey, endpoint] : m_ActiveExits)
      {
        stats[pubkey].first += endpoint->TxRate();
        stats[pubkey].second += endpoint->RxRate();
      }
    }

    /// DO NOT CALL ME
    void
    DelEndpointInfo(const PathID_t& path);

    /// DO NOT CALL ME
    void
    RemoveExit(const exit::Endpoint* ep);

    bool
    QueueOutboundTraffic(net::IPPacket pkt);

    AddressVariant_t
    LocalAddress() const override;

    std::optional<SendStat>
    GetStatFor(AddressVariant_t remote) const override;

    /// sets up networking and starts traffic
    bool
    Start();

    bool
    Stop();

    bool
    ShouldRemove() const;

    bool
    HasLocalMappedAddrFor(const PubKey& pk) const;

    net::ipv6addr_t
    GetIfAddr() const;

    void
    Flush();

    net::ipv6addr_t
    GetIPForIdent(const PubKey pk);
    /// async obtain snode session when it's ready to send
    runtime::Task<std::shared_ptr<exit::BaseSession>>
    ObtainSNodeSession(RouterID router);

   private:
    static runtime::Task<void>
    RunPacketLoop(
        EventLoop_ptr loop,
        runtime::AsyncGenerator<net::IPPacket> packets,
        runtime::Actor& logic,
        ExitEndpoint& self,
        std::weak_ptr<bool> alive);

    static runtime::Task<void>
    RunFlushLoop(
        EventLoop_ptr loop,
        std::shared_ptr<EventLoopTicker> t,
        runtime::Actor& logic,
        ExitEndpoint& self,
        std::weak_ptr<bool> alive);

    runtime::Task<void>
    DispatchHookedDNS(std::shared_ptr<dns::QueryJob> job, dns::Message query);

    runtime::Task<void>
    SendPacketToSNodeAsync(RouterID rid, std::vector<byte_t> pkt, service::ProtocolType type);
    net::ipv6addr_t
    AllocateNewAddress();

    /// obtain ip for service node session, creates a new session if one does
    /// not existing already
    net::ipv6addr_t
    ObtainServiceNodeIP(const RouterID& router);

    bool
    QueueSNodePacket(std::span<const byte_t> buf, net::ipv6addr_t from);

    void
    MarkIPActive(net::ipv6addr_t ip);

    void
    KickIdentOffExit(const PubKey& pk);

    AbstractRouter* m_Router;
    std::shared_ptr<dns::Server> m_Resolver;
    std::string m_Name;
    std::unordered_map<PathID_t, PubKey> m_Paths;

    std::unordered_map<PubKey, exit::Endpoint*> m_ChosenExits;

    std::unordered_multimap<PubKey, std::unique_ptr<exit::Endpoint>> m_ActiveExits;

    using KeyMap_t = std::unordered_map<PubKey, net::ipv6addr_t>;

    KeyMap_t m_KeyToIP;

    using SNodes_t = std::set<PubKey>;
    /// set of pubkeys we treat as snodes
    SNodes_t m_SNodeKeys;

    using SNodeSessions_t = std::unordered_map<RouterID, std::shared_ptr<exit::SNodeSession>>;
    /// snode sessions we are talking to directly
    SNodeSessions_t m_SNodeSessions;

    std::unordered_map<net::ipv6addr_t, PubKey> m_IPToKey;

    net::ipv6addr_t m_IfAddr;
    net::ipv6addr_t m_HigestAddr;

    huint128_t m_NextAddr;
    IPRange m_OurRange;
    std::string m_ifname;

    std::unordered_map<net::ipv6addr_t, llarp_time_t> m_IPActivity;

    std::shared_ptr<vpn::NetworkInterface> m_NetIf;

    SockAddr m_LocalResolverAddr;
    std::vector<SockAddr> m_UpstreamResolvers;

    using PacketQueue_t =
        std::priority_queue<net::IPPacket, std::vector<net::IPPacket>, net::IPPacket::CompareOrder>;

    /// internet to llarp packet queue
    PacketQueue_t m_InetToNetwork;
    DnsConfig m_DNSConf;
    std::shared_ptr<bool> m_Alive{std::make_shared<bool>(true)};
    bool m_ShouldInitTun{true};
    bool m_PermitExit{false};
    bool m_UseV6{false};
    std::unordered_map<PubKey, std::vector<exit::Policy>> m_ExitBlacklist;
    std::unordered_map<PubKey, std::vector<exit::Policy>> m_ExitWhitelist;
    std::optional<net::TrafficPolicy> m_LocalTrafficPolicy;
  };
}  // namespace llarp::handlers
