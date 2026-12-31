#include <llarp/util/alloc.h>
#include <algorithm>
#include <iterator>
#include <variant>
#include <llarp/handlers/tun.hpp>
#include <llarp/handlers/tun_service_adapter.hpp>
#include <llarp/service/endpoint.hpp>
#include <llarp/service/endpoint_auth.hpp>
#include <llarp/service/endpoint_exit.hpp>
#include <llarp/service/endpoint_introset.hpp>
#include <llarp/service/identity.hpp>
#include <sys/types.h>
#include <sys/socket.h>
#include <netdb.h>

#include <llarp/dns/dns.hpp>
#include <llarp/ev/ev.hpp>
#include <llarp/net/net.hpp>
#include <llarp/vpn/packet_router.hpp>
#include <llarp/vpn/platform.hpp>
#include <llarp/router/abstractrouter.hpp>
#include <llarp/router/route_poker.hpp>
#include <llarp/service/context.hpp>
#include <llarp/service/endpoint.hpp>
#include <llarp/service/outbound_context.hpp>
#include <llarp/service/name.hpp>
#include <llarp/service/protocol_type.hpp>
#include <llarp/nodedb.hpp>
#include <llarp/util/fair_queue.hpp>
#include <llarp/util/str.hpp>
#include <llarp/util/logging/buffer.hpp>
#include <llarp/dns/srv_data.hpp>
#include <llarp/constants/net.hpp>
#include <llarp/constants/platform.hpp>

#include <llarp/encoding/bt.hpp>

namespace llarp::handlers
{
  static auto logcat = log::Cat("tun");

  runtime::Task<void>
  TunEndpoint::DispatchHookedDNS(std::shared_ptr<dns::QueryJob> job, dns::Message query)
  {
    return m_DNSState.DispatchHookedDNS(shared_from_this(), std::move(job), std::move(query));
  }

  runtime::Task<bool>
  TunEndpoint::MaybeHookDNS(
      std::shared_ptr<dns::PacketSource_Base> source,
      const dns::Message& query,
      const SockAddr& to,
      const SockAddr& from)
  {
    return m_DNSState.MaybeHookDNS(
        shared_from_this(), std::move(source), query, to, from, m_AddrMap);
  }

  std::shared_ptr<TunEndpoint>
  TunEndpoint::Create(AbstractRouter* r, service::Context* parent)
  {
    auto tun = std::make_shared<TunEndpoint>(r, parent);
    tun->AttachEndpoint();
    return tun;
  }

  TunEndpoint::TunEndpoint(AbstractRouter* r, service::Context* parent)
      : m_router{*r}, m_Context{*parent}
  {
    m_NetIfState.packetRouter = std::make_shared<vpn::PacketRouter>([this](net::IPPacket pkt) {
      try
      {
        HandleGotUserPacket(std::move(pkt));
      }
      catch (std::exception& e)
      {
        log::warning(logcat, "TunEndpoint::HandleGotUserPacket(): {}", e.what());
      }
    });
  }

  void
  TunEndpoint::AttachEndpoint()
  {
    if (not m_Endpoint)
      m_Endpoint = tun::MakeServiceEndpoint(&m_router, &m_Context, weak_from_this());
  }

  const std::shared_ptr<service::Endpoint>&
  TunEndpoint::GetEndpoint() const
  {
    return m_Endpoint;
  }

  std::shared_ptr<EndpointBase>
  TunEndpoint::GetEndpointBase() const
  {
    return m_Endpoint;
  }

  runtime::Actor&
  TunEndpoint::actor()
  {
    return m_Endpoint->actor();
  }

  AbstractRouter*
  TunEndpoint::Router()
  {
    return &m_router;
  }

  const EventLoop_ptr&
  TunEndpoint::Loop()
  {
    return m_Endpoint->Loop();
  }

  std::string
  TunEndpoint::Name() const
  {
    return m_Endpoint->Name();
  }

  bool
  TunEndpoint::SendToOrQueue(
      service::ConvoTag tag, std::span<const byte_t> payload, service::ProtocolType t)
  {
    return m_Endpoint->service::Endpoint::SendToOrQueue(tag, payload, t);
  }

  bool
  TunEndpoint::SendToOrQueue(
      service::ConvoTag tag, std::vector<byte_t>& payload, service::ProtocolType t)
  {
    return m_Endpoint->service::Endpoint::SendToOrQueue(tag, payload, t);
  }

  bool
  TunEndpoint::HasInboundConvo(const service::Address& addr) const
  {
    return m_Endpoint->HasInboundConvo(addr);
  }

  void
  TunEndpoint::MarkAddressOutbound(EndpointBase::AddressVariant_t addr)
  {
    m_Endpoint->MarkAddressOutbound(std::move(addr));
  }

  std::optional<service::ConvoTag>
  TunEndpoint::GetBestConvoTagFor(EndpointBase::AddressVariant_t addr) const
  {
    return m_Endpoint->GetBestConvoTagFor(std::move(addr));
  }

  void
  TunEndpoint::SetupDNS()
  {
    const auto& info = GetVPNInterface()->Info();
    m_DNSState.SetupDNS(
        shared_from_this(), *m_NetIfState.packetRouter, Router(), Loop(), info.index);
  }

  void
  TunEndpoint::Thaw()
  {
    m_DNSState.Reset();
  }

  void
  TunEndpoint::ReconfigureDNS(std::vector<SockAddr> servers)
  {
    m_DNSState.ReconfigureDNS(std::move(servers));
  }

  bool
  TunEndpoint::Configure(const NetworkConfig& conf, const DnsConfig& dnsConf)
  {
    if (conf.m_reachable)
    {
      m_Endpoint->IntroSetState().publishEnabled = true;
      log::info(logcat, "{} setting to be reachable by default", Name());
    }
    else
    {
      m_Endpoint->IntroSetState().publishEnabled = false;
      log::info(logcat, "{} setting to be not reachable by default", Name());
    }

    if (conf.m_AuthType == service::AuthType::eAuthTypeFile)
    {
      m_Endpoint->Auth().SetPolicy(
          service::MakeFileAuthPolicy(&m_router, conf.m_AuthFiles, conf.m_AuthFileType));
    }

    m_DNSState.dnsConfig = dnsConf;
    m_Exit.trafficPolicy = conf.m_TrafficPolicy;
    m_Exit.ownedRanges = conf.m_OwnedRanges;

    m_AddrMap.baseV6Address = conf.m_baseV6Address;

    if (conf.m_PathAlignmentTimeout)
    {
      m_PathAlignmentTimeout = *conf.m_PathAlignmentTimeout;
    }
    else
      m_PathAlignmentTimeout = m_Endpoint->BasePathAlignmentTimeout();

    for (const auto& item : conf.m_mapAddrs)
    {
      if (not MapAddress(item.second, item.first, false))
        return false;
    }

    m_NetIfState.ifName = conf.m_ifname;
    if (m_NetIfState.ifName.empty())
    {
      const auto maybe = m_router.Net().FindFreeTun();
      if (not maybe.has_value())
        throw std::runtime_error("cannot find free interface name");
      m_NetIfState.ifName = *maybe;
    }

    m_AddrMap.ourRange = conf.m_ifaddr;
    if (!m_AddrMap.ourRange.addr.n)
    {
      const auto maybe = m_router.Net().FindFreeRange();
      if (not maybe.has_value())
      {
        throw std::runtime_error("cannot find free address range");
      }
      m_AddrMap.ourRange = *maybe;
    }

    m_AddrMap.ourIP = m_AddrMap.ourRange.addr;
    m_NetIfState.useV6 = false;

    m_AddrMap.persistFile = conf.m_AddrMapPersistFile;
    m_AddrMap.LoadFromDisk(m_Endpoint->Now(), Name());

    return m_Endpoint->BaseConfigure(conf, dnsConf);
  }

  bool
  TunEndpoint::HasLocalIP(const net::ipv6addr_t& ip) const
  {
    return m_AddrMap.HasLocalIP(ip);
  }

  void
  TunEndpoint::FlushNetworkToUserPktQueue()
  {
    m_RX.FlushToNetIf(m_NetIfState.netIf.get());
  }

  runtime::Task<void>
  TunEndpoint::Pump(llarp_time_t now)
  {
    auto self = shared_from_this();
    auto& ownActor = actor();
    co_await ownActor.invoke([this, &now, &ownActor]() -> runtime::Task<void> {
      // flush any packets queued prior to Pump
      FlushNetworkToUserPktQueue();

      co_await m_Endpoint->BasePump(now);

      // flush any packets produced during Endpoint::Pump so we don't trigger a second Pump cycle
      if (ownActor.on_actor())
        FlushNetworkToUserPktQueue();
    });
  }

  std::optional<std::variant<service::Address, RouterID>>
  TunEndpoint::ObtainAddrForIP(net::ipv6addr_t ip) const
  {
    return m_AddrMap.ObtainAddrForIP(ip);
  }

  runtime::Task<std::optional<dns::Message>>
  TunEndpoint::HandleHookedDNSMessage(dns::Message msg)
  {
    return m_DNSState.HandleHookedDNSMessage(
        shared_from_this(),
        *m_Endpoint,
        &m_Context,
        &m_router,
        m_AddrMap,
        SupportsV6(),
        PathAlignmentTimeout(),
        std::move(msg));
  }

  void
  TunEndpoint::ResetInternalState()
  {
    m_Endpoint->BaseResetInternalState();
  }

  bool
  TunEndpoint::SupportsV6() const
  {
    return m_NetIfState.useV6;
  }

  bool
  TunEndpoint::ShouldHookDNSMessage(const dns::Message& msg) const
  {
    return m_DNSState.ShouldHookDNSMessage(msg, m_AddrMap);
  }

  bool
  TunEndpoint::MapAddress(const service::Address& addr, net::ipv6addr_t ip, bool SNode)
  {
    if (not m_AddrMap.MapAddress(addr, ip, SNode, m_Endpoint->Now(), Name()))
      return false;
    MarkAddressOutbound(addr);
    return true;
  }

  std::string
  TunEndpoint::GetIfName() const
  {
    return m_NetIfState.ifName;
  }

  bool
  TunEndpoint::Start()
  {
    if (not m_Endpoint->BaseStart())
      return false;
    return SetupNetworking();
  }

  bool
  TunEndpoint::IsSNode() const
  {
    // TODO : implement me
    return false;
  }

  void
  TunEndpoint::QueueIPPacket(std::shared_ptr<vpn::PacketRouter> pkt_router, net::IPPacket pkt)
  {
    m_TX.QueueIPPacket(actor(), weak_from_this(), std::move(pkt_router), std::move(pkt));
  }

  bool
  TunEndpoint::SetupTun()
  {
    m_AddrMap.InitAllocator();
    log::info(logcat, "{} set {} to have address {}", Name(), m_NetIfState.ifName, m_AddrMap.ourIP);
    log::info(
        logcat, "{} allocated up to {} on range {}", Name(), m_AddrMap.maxIP, m_AddrMap.ourRange);

    const service::Address ourAddr = m_Endpoint->GetIdentity().pub.Addr();

    if (not MapAddress(ourAddr, GetIfAddr(), false))
    {
      return false;
    }

    if (not m_NetIfState.CreateInterface(
            Router(), m_AddrMap.ourRange, m_AddrMap.baseV6Address, Name()))
      return false;

    m_NetIfState.StartPacketLoop(
        Router(),
        weak_from_this(),
        [this](std::shared_ptr<vpn::PacketRouter> pktRouter, net::IPPacket pkt) {
          QueueIPPacket(std::move(pktRouter), std::move(pkt));
        });

    m_AddrMap.ourIPv6 = net::ipv6addr_t::from_host(
        llarp::uint128_t{
            0xfd2e'6c6f'6b69'0000, net::ToHost(llarp::net::TruncateV6(m_AddrMap.ourRange.addr)).h});

    if (auto maybe = m_router.Net().GetInterfaceIPv6Address(m_NetIfState.ifName))
    {
      m_AddrMap.ourIPv6 = *maybe;
      log::info(logcat, "{} has ipv6 address {}", Name(), m_AddrMap.ourIPv6);
    }

    if (not MapAddress(ourAddr, m_AddrMap.ourIPv6, false))
      return false;

    log::info(logcat, "{} setting up dns...", Name());
    SetupDNS();
    Loop()->spawn(tun::DNSManager::ResetDNSModeOnLoop(Loop(), &m_router));
    return HasAddress(ourAddr.as_array());
  }

  std::unordered_map<std::string, std::string>
  TunEndpoint::NotifyParams() const
  {
    auto env = m_Endpoint->BaseNotifyParams();
    m_NetIfState.FillNotifyParams(env, m_AddrMap.ourIP, m_AddrMap.ourRange);
    return env;
  }

  bool
  TunEndpoint::SetupNetworking()
  {
    log::info(logcat, "Set Up networking for {}", Name());
    return SetupTun();
  }

  runtime::Task<void>
  TunEndpoint::Tick(llarp_time_t now)
  {
    return m_Endpoint->BaseTick(now);
  }

  bool
  TunEndpoint::Stop()
  {
    // stop vpn tunnel
    m_NetIfState.Stop();
    m_DNSState.Stop();
    // save address map if applicable
    m_AddrMap.SaveToDisk(Name(), [this](const service::Address& a) { return HasInboundConvo(a); });
    return m_Endpoint->BaseStop();
  }

  std::optional<service::Address>
  TunEndpoint::ObtainExitAddressFor(
      net::ipv6addr_t ip,
      std::function<service::Address(std::unordered_set<service::Address>)> exitSelectionStrat)
  {
    return m_Exit.ObtainExitAddressFor(
        ip, m_router.Net(), m_Endpoint->Exit().exitMap, std::move(exitSelectionStrat));
  }

  void
  TunEndpoint::HandleGotUserPacket(net::IPPacket pkt)
  {
    m_TX.HandleGotUserPacket(
        std::move(pkt),
        *m_Endpoint,
        m_AddrMap,
        weak_from_this(),
        tun::TX::Callbacks{
            .name = [this]() { return Name(); },
            .alignmentTimeout = [this]() { return PathAlignmentTimeout(); },
            .obtainExitAddress =
                [this](const net::ipv6addr_t& ip) { return ObtainExitAddressFor(ip); },
            .writeICMPUnreachable =
                [this](
                    std::span<const byte_t> buf,
                    const net::ipv6addr_t& dst,
                    const net::ipv6addr_t& src) { HandleWriteIPPacket(buf, dst, src, 0); },
            .sendToOrQueue =
                [this](
                    service::ConvoTag tag,
                    std::vector<byte_t>& payload,
                    service::ProtocolType type) { return SendToOrQueue(tag, payload, type); },
            .markIPActive = [this](const net::ipv6addr_t& ip) { MarkIPActive(ip); },
        });
  }

  bool
  TunEndpoint::ShouldAllowTraffic(const net::IPPacket& pkt) const
  {
    return m_Exit.ShouldAllowTraffic(pkt);
  }

  bool
  TunEndpoint::HandleInboundPacket(
      const service::ConvoTag tag,
      std::span<const byte_t> buf,
      service::ProtocolType t,
      uint64_t seqno)
  {
    return m_RX.HandleInboundPacket(
        tag,
        buf,
        t,
        seqno,
        m_Endpoint->Exit().enabled,
        m_AddrMap,
        m_Exit,
        m_Endpoint->Now(),
        Name(),
        m_Endpoint->GetEndpointWithConvoTag(tag),
        actor(),
        m_NetIfState.netIf.get(),
        [this]() { m_Endpoint->TriggerPump(); });
  }

  bool
  TunEndpoint::HandleInboundPacket(
      const service::ConvoTag tag,
      std::vector<byte_t>&& buf,
      service::ProtocolType t,
      uint64_t seqno)
  {
    return m_RX.HandleInboundPacket(
        tag,
        std::move(buf),
        t,
        seqno,
        m_Endpoint->Exit().enabled,
        m_AddrMap,
        m_Exit,
        m_Endpoint->Now(),
        Name(),
        m_Endpoint->GetEndpointWithConvoTag(tag),
        actor(),
        m_NetIfState.netIf.get(),
        [this]() { m_Endpoint->TriggerPump(); });
  }

  bool
  TunEndpoint::WriteIPPacket(
      net::IPPacket pkt, net::ipv6addr_t src, net::ipv6addr_t dst, uint64_t seqno)
  {
    return m_RX.WriteIPPacket(
        std::move(pkt), src, dst, seqno, actor(), m_NetIfState.netIf.get(), [this]() {
          m_Endpoint->TriggerPump();
        });
  }

  bool
  TunEndpoint::HandleWriteIPPacket(
      std::span<const byte_t> b, net::ipv6addr_t src, net::ipv6addr_t dst, uint64_t seqno)
  {
    return m_RX.HandleWriteIPPacket(
        b, src, dst, seqno, actor(), m_NetIfState.netIf.get(), [this]() {
          m_Endpoint->TriggerPump();
        });
  }

  net::ipv6addr_t
  TunEndpoint::GetIfAddr() const
  {
    return m_AddrMap.ourIP;
  }

  net::ipv6addr_t
  TunEndpoint::ObtainIPForAddr(std::variant<service::Address, RouterID> addr)
  {
    return m_AddrMap.ObtainIPForAddr(addr, m_Endpoint->Now(), Name());
  }

  bool
  TunEndpoint::HasRemoteForIP(net::ipv6addr_t ip) const
  {
    return m_AddrMap.HasRemoteForIP(ip);
  }

  void
  TunEndpoint::MarkIPActive(net::ipv6addr_t ip)
  {
    m_AddrMap.MarkIPActive(ip, m_Endpoint->Now(), Name());
  }

  void
  TunEndpoint::MarkIPActiveForever(net::ipv6addr_t ip)
  {
    m_AddrMap.MarkIPActiveForever(ip);
  }

  TunEndpoint::~TunEndpoint() = default;

  vpn::NetworkInterface*
  TunEndpoint::GetVPNInterface()
  {
    return m_NetIfState.netIf.get();
  }

  int
  TunEndpoint::Rank() const
  {
    return 0;
  }

  std::string_view
  TunEndpoint::ResolverName() const
  {
    return "lokinet";
  }

  std::shared_ptr<void>
  TunEndpoint::GetOwnerSelf()
  {
    return shared_from_this();
  }

  std::weak_ptr<void>
  TunEndpoint::GetOwnerWeak()
  {
    return weak_from_this();
  }

  void
  TunEndpoint::SendPacketToRemote(std::span<const byte_t>, service::ProtocolType)
  {}

  std::shared_ptr<dns::Server>
  TunEndpoint::DNS() const
  {
    return m_DNSState.dns;
  }

  bool
  TunEndpoint::HasIfAddr() const
  {
    return true;
  }

  std::optional<net::TrafficPolicy>
  TunEndpoint::GetExitPolicy() const
  {
    return m_Exit.trafficPolicy;
  }

  std::set<IPRange>
  TunEndpoint::GetOwnedRanges() const
  {
    return m_Exit.ownedRanges;
  }

  llarp_time_t
  TunEndpoint::PathAlignmentTimeout() const
  {
    return m_PathAlignmentTimeout;
  }

  bool
  TunEndpoint::HasAddress(const AlignedBuffer<32>& addr) const
  {
    return m_AddrMap.HasAddress(addr);
  }

}  // namespace llarp::handlers
