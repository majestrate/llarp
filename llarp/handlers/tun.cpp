#include <llarp/util/alloc.h>
#include <algorithm>
#include <iterator>
#include <variant>
#include <llarp/handlers/tun.hpp>
#include <sys/types.h>
#include <sys/socket.h>
#include <netdb.h>

#include <llarp/dns/dns.hpp>
#include <llarp/ev/ev.hpp>
#include <llarp/net/net.hpp>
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
    auto self = shared_from_this();
    if (auto reply = co_await HandleHookedDNSMessage(std::move(query)))
    {
      auto buf = reply->ToBuffer();
      co_await job->SendReply(buf);
      Router()->TriggerPump();
    }
    else
      co_await job->Cancel();
  }

  runtime::Task<bool>
  TunEndpoint::MaybeHookDNS(
      std::shared_ptr<dns::PacketSource_Base> source,
      const dns::Message& query,
      const SockAddr& to,
      const SockAddr& from)
  {
    if (not ShouldHookDNSMessage(query))
      co_return false;

    auto job = std::make_shared<dns::QueryJob>(std::move(source), query, to, from);
    auto& ownActor = actor();
    ownActor.dispatch(
        [weak = weak_from_this(),
         job = std::move(job),
         q = query]() mutable -> runtime::Task<void> {
          auto self = weak.lock();
          if (not self)
            co_return;
          co_await self->DispatchHookedDNS(std::move(job), std::move(q));
        });
    co_return true;
  }

  /// Intercepts DNS IP packets on platforms where binding to a low port isn't viable.
  /// (windows/macos/ios/android ... aka everything that is not linux... funny that)
  class DnsInterceptor : public dns::PacketSource_Base
  {
    std::shared_ptr<vpn::IPacketSink> m_Sink;
    net::ipaddr_t m_OurIP;
    std::vector<SockAddr> m_Upstreams;

   public:
    explicit DnsInterceptor(
        std::shared_ptr<vpn::IPacketSink> sink, net::ipaddr_t our_ip, llarp::DnsConfig conf)
        : m_Sink{std::move(sink)}
        , m_OurIP{std::move(our_ip)}
        , m_Upstreams{std::move(conf.m_upstreamDNS)}
    {}

    ~DnsInterceptor() override = default;

    runtime::Task<void>
    SendTo(const SockAddr& to, const SockAddr& from, std::span<const byte_t> buf) const override
    {
      if (not m_Sink)
        co_return;
      auto pkt = net::IPPacket::make_udp(from, to, buf);

      if (pkt.empty())
        co_return;
      const std::array<std::span<const byte_t>, 1> batch{pkt.ConstBuffer()};
      co_await m_Sink->WritePackets(batch);
    }

    void
    Stop() override {};

    std::optional<SockAddr>
    BoundOn() const override
    {
      return std::nullopt;
    }

    void
    SetUpstreams(std::vector<SockAddr> upstreams)
    {
      m_Upstreams = std::move(upstreams);
    }

    bool
    WouldLoop(const SockAddr& to, const SockAddr& from) const override
    {
      for (const auto& upstream : m_Upstreams)
      {
        if (upstream == to or upstream == from)
          return true;
      }
      return false;
    }
  };

  class TunDNS : public dns::Server
  {
    std::shared_ptr<DnsInterceptor> m_Interceptor;
    net::ipaddr_t m_OurIP;
    std::weak_ptr<TunEndpoint> m_Endpoint;

   public:
    std::shared_ptr<dns::PacketSource_Base> PacketSource;

    ~TunDNS() override = default;

    explicit TunDNS(const std::shared_ptr<TunEndpoint>& ep, const llarp::DnsConfig& conf)
        : dns::Server{ep->Router()->loop(), ep->Router()->logicActor(), conf, 0}
        , m_OurIP{ep->GetIfAddr()}
        , m_Endpoint{ep}
    {}

    class TunReplySink final : public vpn::IPacketSink
    {
      std::weak_ptr<TunEndpoint> m_Endpoint;

     public:
      explicit TunReplySink(std::weak_ptr<TunEndpoint> ep) : m_Endpoint{std::move(ep)}
      {}

      runtime::Task<bool>
      WritePackets(std::span<const std::span<const byte_t>> packets) override
      {
        std::vector<net::IPPacket> parsed;
        parsed.reserve(packets.size());
        bool ok = true;
        for (const auto& buf : packets)
        {
          net::IPPacket pkt;
          if (pkt.Load(buf))
            parsed.push_back(std::move(pkt));
          else
            ok = false;
        }
        auto ep = m_Endpoint.lock();
        if (not ep)
          co_return false;
        auto& epActor = ep->actor();
        co_return co_await epActor.invoke([&parsed, &ep, &ok]() -> bool {
          for (const auto& pkt : parsed)
          {
            if (not ep->HandleWriteIPPacket(pkt.ConstBuffer(), pkt.srcv6(), pkt.dstv6(), 0))
              ok = false;
          }
          return ok;
        });
      }
    };

    std::shared_ptr<dns::PacketSource_Base>
    MakePacketSourceOn(const SockAddr&, const llarp::DnsConfig& conf) override
    {
      auto ptr = std::make_shared<DnsInterceptor>(
          std::make_shared<TunReplySink>(m_Endpoint), m_OurIP, conf);
      m_Interceptor = ptr;
      PacketSource = std::static_pointer_cast<dns::PacketSource_Base>(ptr);
      return PacketSource;
    }

    void
    SetUpstreams(std::vector<SockAddr> upstreams)
    {
      if (m_Interceptor)
        m_Interceptor->SetUpstreams(std::move(upstreams));
    }
  };

  namespace
  {
    struct TunServiceEndpoint final : public service::Endpoint
    {
      std::weak_ptr<TunEndpoint> m_Tun;

      TunServiceEndpoint(
          AbstractRouter* r, service::Context* parent, std::weak_ptr<TunEndpoint> tun)
          : service::Endpoint{r, parent}, m_Tun{std::move(tun)}
      {}

      std::shared_ptr<void>
      GetOwnerSelf() override
      {
        return m_Tun.lock();
      }

      std::weak_ptr<void>
      GetOwnerWeak() override
      {
        return m_Tun;
      }

      bool
      Configure(const NetworkConfig& conf, const DnsConfig& dnsConf) override
      {
        if (auto tun = m_Tun.lock())
          return tun->Configure(conf, dnsConf);
        return false;
      }

      bool
      Start() override
      {
        if (auto tun = m_Tun.lock())
          return tun->Start();
        return false;
      }

      bool
      Stop() override
      {
        if (auto tun = m_Tun.lock())
          return tun->Stop();
        return service::Endpoint::Stop();
      }

      runtime::Task<void>
      Tick(llarp_time_t now) override
      {
        if (auto tun = m_Tun.lock())
          co_await tun->Tick(now);
      }

      runtime::Task<void>
      Pump(llarp_time_t now) override
      {
        if (auto tun = m_Tun.lock())
          co_await tun->Pump(now);
      }

      void
      ResetInternalState() override
      {
        if (auto tun = m_Tun.lock())
          tun->ResetInternalState();
      }

      void
      Thaw() override
      {
        if (auto tun = m_Tun.lock())
          tun->Thaw();
      }

      std::string
      GetIfName() const override
      {
        if (auto tun = m_Tun.lock())
          return tun->GetIfName();
        return {};
      }

      std::unordered_map<std::string, std::string>
      NotifyParams() const override
      {
        if (auto tun = m_Tun.lock())
          return tun->NotifyParams();
        return service::Endpoint::NotifyParams();
      }

      std::shared_ptr<dns::Server>
      DNS() const override
      {
        if (auto tun = m_Tun.lock())
          return tun->DNS();
        return nullptr;
      }

      vpn::NetworkInterface*
      GetVPNInterface() override
      {
        if (auto tun = m_Tun.lock())
          return tun->GetVPNInterface();
        return nullptr;
      }

      bool
      SetupNetworking() override
      {
        if (auto tun = m_Tun.lock())
          return tun->SetupNetworking();
        return false;
      }

      void
      SendPacketToRemote(std::span<const byte_t> pkt, service::ProtocolType t) override
      {
        if (auto tun = m_Tun.lock())
          tun->SendPacketToRemote(pkt, t);
      }

      bool
      HandleInboundPacket(
          const service::ConvoTag tag,
          std::span<const byte_t> pkt,
          service::ProtocolType t,
          uint64_t seqno) override
      {
        if (auto tun = m_Tun.lock())
          return tun->HandleInboundPacket(tag, pkt, t, seqno);
        return false;
      }

      bool
      HandleInboundPacket(
          const service::ConvoTag tag,
          std::vector<byte_t>&& pkt,
          service::ProtocolType t,
          uint64_t seqno) override
      {
        if (auto tun = m_Tun.lock())
          return tun->HandleInboundPacket(tag, std::move(pkt), t, seqno);
        return false;
      }

      bool
      HasIfAddr() const override
      {
        if (auto tun = m_Tun.lock())
          return tun->HasIfAddr();
        return false;
      }

      net::ipv6addr_t
      GetIfAddr() const override
      {
        if (auto tun = m_Tun.lock())
          return tun->GetIfAddr();
        return {};
      }

      bool
      SupportsV6() const override
      {
        if (auto tun = m_Tun.lock())
          return tun->SupportsV6();
        return false;
      }

      std::optional<net::TrafficPolicy>
      GetExitPolicy() const override
      {
        if (auto tun = m_Tun.lock())
          return tun->GetExitPolicy();
        return std::nullopt;
      }

      std::set<IPRange>
      GetOwnedRanges() const override
      {
        if (auto tun = m_Tun.lock())
          return tun->GetOwnedRanges();
        return {};
      }

      llarp_time_t
      PathAlignmentTimeout() const override
      {
        if (auto tun = m_Tun.lock())
          return tun->PathAlignmentTimeout();
        return service::Endpoint::PathAlignmentTimeout();
      }

      net::ipv6addr_t
      ObtainIPForAddr(std::variant<service::Address, RouterID> addr) override
      {
        if (auto tun = m_Tun.lock())
          return tun->ObtainIPForAddr(std::move(addr));
        return {};
      }

      std::optional<std::variant<service::Address, RouterID>>
      ObtainAddrForIP(net::ipv6addr_t ip) const override
      {
        if (auto tun = m_Tun.lock())
          return tun->ObtainAddrForIP(ip);
        return std::nullopt;
      }

      bool
      SendToOrQueue(
          service::ConvoTag tag, std::span<const byte_t> payload, service::ProtocolType t) override
      {
        if (auto tun = m_Tun.lock())
          return tun->SendToOrQueue(tag, payload, t);
        return false;
      }

      bool
      SendToOrQueue(
          service::ConvoTag tag, std::vector<byte_t>& payload, service::ProtocolType t) override
      {
        if (auto tun = m_Tun.lock())
          return tun->SendToOrQueue(tag, payload, t);
        return false;
      }
    };
  }  // namespace

  std::shared_ptr<TunEndpoint>
  TunEndpoint::Create(AbstractRouter* r, service::Context* parent)
  {
    auto tun = std::make_shared<TunEndpoint>(r, parent);
    tun->AttachEndpoint();
    return tun;
  }

  TunEndpoint::TunEndpoint(AbstractRouter* r, service::Context* parent)
      : m_router{r}, m_Context{parent}
  {
    m_PacketRouter = std::make_shared<vpn::PacketRouter>([this](net::IPPacket pkt) {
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
      m_Endpoint = std::make_shared<TunServiceEndpoint>(m_router, m_Context, weak_from_this());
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
    return m_router;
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
    if (m_DnsConfig.m_raw_dns)
    {
      auto dns = std::make_shared<TunDNS>(shared_from_this(), m_DnsConfig);
      m_DNS = dns;

      m_PacketRouter->AddUDPHandler(
          huint16_t{53}, [weak = weak_from_this(), dns](net::IPPacket pkt) {
            auto self = weak.lock();
            if (not self)
              return;
            auto& ownActor = self->actor();
            ownActor.dispatch(
                [weak, dns_srv = dns, p = std::move(pkt)]() mutable -> runtime::Task<void> {
                  auto ep = weak.lock();
                  if (not ep)
                    co_return;
                  auto dns_pkt_src = dns_srv->PacketSource;
                  if (const auto& reply = p.reply_sink)
                    dns_pkt_src = std::make_shared<dns::PacketSource_Wrapper>(dns_pkt_src, reply);
                  const auto dst = p.dst();
                  const auto src = p.src();
                  if (auto l4 = p.L4Buffer())
                  {
                    if (co_await dns_srv->MaybeHandlePacket(std::move(dns_pkt_src), dst, src, *l4))
                      co_return;
                  }
                  auto& epActor = ep->actor();
                  co_await epActor.invoke([&ep, &p]() {
                    try
                    {
                      ep->HandleGotUserPacket(std::move(p));
                    }
                    catch (std::exception& e)
                    {
                      log::warning(logcat, "TunEndpoint::HandleGotUserPacket(): {}", e.what());
                    }
                  });
                });
          });
    }
    else
    {
      auto& logicActor = Router()->logicActor();
      m_DNS = std::make_shared<dns::Server>(Loop(), logicActor, m_DnsConfig, info.index);
    }

    m_DNS->AddResolver(weak_from_this());
    m_DNS->Start();

    if (m_DnsConfig.m_raw_dns)
    {
      if (m_RawDNS)
        m_RawDNS->Start();
    }
  }

  void
  TunEndpoint::Thaw()
  {
    if (m_DNS)
      m_DNS->Reset();
  }

  void
  TunEndpoint::ReconfigureDNS(std::vector<SockAddr> servers)
  {
    if (m_DnsConfig.m_raw_dns)
      if (auto* tundns = dynamic_cast<TunDNS*>(m_DNS.get()))
        tundns->SetUpstreams(servers);

    if (m_DNS)
    {
      for (auto weak : m_DNS->GetAllResolvers())
      {
        if (auto ptr = weak.lock())
          ptr->ResetResolver(servers);
      }
    }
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
          service::MakeFileAuthPolicy(m_router, conf.m_AuthFiles, conf.m_AuthFileType));
    }

    m_DnsConfig = dnsConf;
    m_TrafficPolicy = conf.m_TrafficPolicy;
    m_OwnedRanges = conf.m_OwnedRanges;

    m_BaseV6Address = conf.m_baseV6Address;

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

    m_IfName = conf.m_ifname;
    if (m_IfName.empty())
    {
      const auto maybe = m_router->Net().FindFreeTun();
      if (not maybe.has_value())
        throw std::runtime_error("cannot find free interface name");
      m_IfName = *maybe;
    }

    m_OurRange = conf.m_ifaddr;
    if (!m_OurRange.addr.n)
    {
      const auto maybe = m_router->Net().FindFreeRange();
      if (not maybe.has_value())
      {
        throw std::runtime_error("cannot find free address range");
      }
      m_OurRange = *maybe;
    }

    m_OurIP = m_OurRange.addr;
    m_UseV6 = false;

    m_PersistAddrMapFile = conf.m_AddrMapPersistFile;
    if (m_PersistAddrMapFile)
    {
      const auto& file = *m_PersistAddrMapFile;
      if (fs::exists(file))
      {
        bool shouldLoadFile = true;
        {
          constexpr auto LastModifiedWindow = 1min;
          const auto lastmodified = fs::last_write_time(file);
          const auto now = decltype(lastmodified)::clock::now();
          if (now < lastmodified or now - lastmodified > LastModifiedWindow)
          {
            shouldLoadFile = false;
          }
        }
        std::vector<char> data;
        if (auto maybe = util::OpenFileStream<fs::ifstream>(file, std::ios_base::binary);
            maybe and shouldLoadFile)
        {
          log::info(logcat, "{} loading address map file from {}", Name(), file);
          maybe->seekg(0, std::ios_base::end);
          const size_t len = maybe->tellg();
          maybe->seekg(0, std::ios_base::beg);
          data.resize(len);
          log::info(logcat, "{} reading {} bytes", Name(), len);
          maybe->read(data.data(), data.size());
        }
        else
        {
          if (shouldLoadFile)
          {
            log::info(
                logcat, "{} address map file {} does not exist, so we won't load it", Name(), file);
          }
          else
            log::info(logcat, "{} address map file {} not loaded because it's stale", Name(), file);
        }
        if (not data.empty())
        {
          std::string_view bdata{data.data(), data.size()};
          log::debug(logcat, "{} parsing address map data: {}", Name(), bdata);
          const auto parsed = llarp::bt_deserialize<llarp::bt_dict>(llarp::to_const_span(bdata));
          for (const auto& [key, value] : parsed)
          {
            net::ipv6addr_t ip{};
            if (not ip.FromString(key))
            {
              log::warning(logcat, "{} malformed IP in addr map data: {}", Name(), key);
              continue;
            }
            if (m_OurIP == ip)
              continue;
            if (not m_OurRange.Contains(ip))
            {
              log::warning(logcat, "{} out of range IP in addr map data: {}", Name(), ip);
              continue;
            }
            EndpointBase::AddressVariant_t addr;

            if (const auto* str = std::get_if<std::string>(&value))
            {
              if (auto maybe = service::ParseAddress(*str))
              {
                addr = *maybe;
              }
              else
              {
                log::warning(logcat, "{} invalid address in addr map: {}", Name(), *str);
                continue;
              }
            }
            else
            {
              log::warning(logcat, "{} invalid first entry in addr map, not a string", Name());
              continue;
            }
            if (const auto* loki = std::get_if<service::Address>(&addr))
            {
              m_IPToAddr.emplace(ip, loki->as_array());
              m_AddrToIP.emplace(loki->as_array(), ip);
              m_SNodes[loki->as_array()] = false;
              log::info(logcat, "{} remapped {} to {}", Name(), ip, *loki);
            }
            if (const auto* snode = std::get_if<RouterID>(&addr))
            {
              m_IPToAddr.emplace(ip, snode->as_array());
              m_AddrToIP.emplace(snode->as_array(), ip);
              m_SNodes[snode->as_array()] = true;
              log::info(logcat, "{} remapped {} to {}", Name(), ip, *snode);
            }
            if (m_NextIP < net::ToHost(ip))
              m_NextIP = net::ToHost(ip);
            // make sure we dont unmap this guy
            MarkIPActive(ip);
          }
        }
      }
      else
      {
        log::info(
            logcat,
            "{} skipping loading addr map at {} as it does not currently exist",
            Name(),
            file);
      }
    }

    return m_Endpoint->BaseConfigure(conf, dnsConf);
  }

  bool
  TunEndpoint::HasLocalIP(const net::ipv6addr_t& ip) const
  {
    return m_IPToAddr.find(ip) != m_IPToAddr.end();
  }

  void
  TunEndpoint::FlushNetworkToUserPktQueue()
  {
    if (m_NetworkToUserPktQueue.empty() or not m_NetIf)
      return;

    auto queued = std::exchange(m_NetworkToUserPktQueue, {});
    for (auto& write : util::OrderRoundRobinByFlow(
             std::move(queued),
             m_NetworkToUserDrainCursor,
             [](const WritePacket& w) { return w.src; },
             [](const WritePacket& a, const WritePacket& b) { return a.seqno < b.seqno; },
             [](const net::ipv6addr_t& a, const net::ipv6addr_t& b) { return a.n < b.n; }))
    {
      m_NetIf->WritePacket(std::move(write.pkt));
    }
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

  static bool
  is_random_snode(const dns::Message& msg)
  {
    return msg.questions[0].IsName("random.snode");
  }

  static bool
  is_localhost_loki(const dns::Message& msg)
  {
    return msg.questions[0].IsLocalhost();
  }

  static dns::Message&
  clear_dns_message(dns::Message& msg)
  {
    msg.authorities.resize(0);
    msg.additional.resize(0);
    msg.answers.resize(0);
    msg.hdr_fields &= ~dns::flags_RCODENameError;
    return msg;
  }

  std::optional<std::variant<service::Address, RouterID>>
  TunEndpoint::ObtainAddrForIP(net::ipv6addr_t ip) const
  {
    auto itr = m_IPToAddr.find(ip);
    if (itr == m_IPToAddr.end())
      return std::nullopt;
    if (m_SNodes.at(itr->second))
      return RouterID{itr->second};
    else
      return service::Address{itr->second};
  }

  runtime::Task<std::optional<dns::Message>>
  TunEndpoint::HandleHookedDNSMessage(dns::Message msg)
  {
    auto self = shared_from_this();
    auto& ownActor = actor();
    co_return co_await ownActor.invoke(
        [this, &ownActor, &msg]() -> runtime::Task<std::optional<dns::Message>> {
          auto ReplyToSNodeDNSWhenReady = [this, &ownActor](
                                              RouterID snode, dns::Message replyMsg, bool isV6)
              -> runtime::Task<std::optional<dns::Message>> {
            auto [s, tag] = co_await m_Endpoint->EnsurePathToSNode(snode);
            co_return co_await ownActor.invoke(
                [this, &snode, &s, &replyMsg, &isV6]() -> std::optional<dns::Message> {
                  PopulateDNSReply(snode, s, replyMsg, isV6);
                  return replyMsg;
                });
          };

          auto ReplyToLokiDNSWhenReady =
              [this, &ownActor, timeout = PathAlignmentTimeout()](
                  service::Address addr,
                  dns::Message replyMsg,
                  bool isV6) -> runtime::Task<std::optional<dns::Message>> {
            if (HasInboundConvo(addr))
            {
              // if we have an inbound convo to this address don't mark as outbound so we don't have
              // a state race this codepath is hit when an application verifies that reverse and
              // forward dns records match for an inbound session
              PopulateDNSReply(addr, this, replyMsg, isV6);
              co_return replyMsg;
            }
            MarkAddressOutbound(addr);
            auto* ctx = co_await m_Endpoint->EnsurePathToService(addr, timeout);
            co_return co_await ownActor.invoke(
                [this, &addr, ctx, &replyMsg, &isV6]() -> std::optional<dns::Message> {
                  PopulateDNSReply(addr, ctx, replyMsg, isV6);
                  return replyMsg;
                });
          };

          if (msg.answers.size() > 0)
          {
            const auto& answer = msg.answers[0];
            if (answer.HasCNameForTLD(".snode"))
            {
              std::vector<byte_t> raw{answer.rData.begin(), answer.rData.end()};
              std::span<byte_t> buf{raw};
              auto qname = dns::DecodeName(buf, true);
              if (not qname)
                co_return std::nullopt;
              RouterID addr;
              if (not addr.FromString(*qname))
                co_return std::nullopt;
              co_return co_await ReplyToSNodeDNSWhenReady(addr, clear_dns_message(msg), false);
            }
            else if (answer.HasCNameForTLD(".loki"))
            {
              std::vector<byte_t> raw{answer.rData.begin(), answer.rData.end()};
              std::span<byte_t> buf{raw};
              auto qname = dns::DecodeName(buf, true);
              if (not qname)
                co_return std::nullopt;

              service::Address addr;
              if (not addr.FromString(*qname))
                co_return std::nullopt;

              co_return co_await ReplyToLokiDNSWhenReady(addr, clear_dns_message(msg), false);
            }
          }
          if (msg.questions.size() != 1)
          {
            log::warning(logcat, "bad number of dns questions: {}", msg.questions.size());
            co_return std::nullopt;
          }
          std::string qname = msg.questions[0].Name();
          const auto nameparts = split(qname, ".");
          std::string lnsName;
          if (nameparts.size() >= 2 and qname.ends_with(".loki"))
          {
            lnsName = nameparts[nameparts.size() - 2];
            lnsName += ".loki"sv;
          }
          if (msg.questions[0].qtype == dns::qTypeTXT)
          {
            RouterID snode;
            if (snode.FromString(qname))
            {
              auto found = co_await m_router->LookupRouter(snode);
              co_return co_await ownActor.invoke([&found, &msg]() -> std::optional<dns::Message> {
                if (found.empty())
                {
                  msg.AddNXReply();
                }
                else
                {
                  std::string recs;
                  for (const auto& rc : found)
                    recs += rc.ToTXTRecord();
                  msg.AddTXTReply(std::move(recs));
                }
                return msg;
              });
            }
            else if (msg.questions[0].IsLocalhost() and msg.questions[0].HasSubdomains())
            {
              const auto subdomain = msg.questions[0].Subdomains();
              if (subdomain == "exit")
              {
                if (m_Endpoint->HasExit())
                {
                  std::string s;
                  m_Endpoint->Exit().exitMap.ForEachEntry(
                      [&s](const auto& range, const auto& exit) {
                        fmt::format_to(std::back_inserter(s), "{}={}; ", range, exit);
                      });
                  msg.AddTXTReply(std::move(s));
                }
                else
                {
                  msg.AddNXReply();
                }
              }
              else if (subdomain == "netid")
              {
                msg.AddTXTReply(fmt::format("netid={};", m_router->rc().netID));
              }
              else
              {
                msg.AddNXReply();
              }
            }
            else
            {
              msg.AddNXReply();
            }

            co_return msg;
          }
          else if (msg.questions[0].qtype == dns::qTypeMX)
          {
            // mx record
            service::Address addr;
            if (addr.FromString(qname, ".loki") || addr.FromString(qname, ".snode")
                || is_random_snode(msg) || is_localhost_loki(msg))
            {
              msg.AddMXReply(qname, 1);
            }
            else if (service::NameIsValid(lnsName))
            {
              auto maybe = co_await m_Endpoint->LookupNameAsync(lnsName);
              co_return co_await ownActor.invoke([&maybe, &msg]() -> std::optional<dns::Message> {
                if (maybe.has_value())
                {
                  var::visit([&](auto&& value) { msg.AddMXReply(value.ToString(), 1); }, *maybe);
                }
                else
                {
                  msg.AddNXReply();
                }
                return msg;
              });
            }
            else
              msg.AddNXReply();
            co_return msg;
          }
          else if (msg.questions[0].qtype == dns::qTypeCNAME)
          {
            if (is_random_snode(msg))
            {
              if (auto random = co_await Router()->GetRandomGoodRouter())
              {
                msg.AddCNAMEReply(random->ToString(), 1);
              }
              else
                msg.AddNXReply();
            }
            else if (msg.questions[0].IsLocalhost() and msg.questions[0].HasSubdomains())
            {
              const auto subdomain = msg.questions[0].Subdomains();
              if (subdomain == "exit" and m_Endpoint->HasExit())
              {
                m_Endpoint->Exit().exitMap.ForEachEntry([&msg](const auto&, const auto& exit) {
                  msg.AddCNAMEReply(exit.ToString(), 1);
                });
              }
              else
              {
                msg.AddNXReply();
              }
            }
            else if (is_localhost_loki(msg))
            {
              size_t counter = 0;
              m_Context->ForEachService(
                  [&](const std::string&,
                      const std::shared_ptr<service::Endpoint>& service) -> bool {
                    const service::Address addr = service->GetIdentity().pub.Addr();
                    msg.AddCNAMEReply(addr.ToString(), 1);
                    ++counter;
                    return true;
                  });
              if (counter == 0)
                msg.AddNXReply();
            }
            else
              msg.AddNXReply();
            co_return msg;
          }
          else if (
              msg.questions[0].qtype == dns::qTypeA || msg.questions[0].qtype == dns::qTypeAAAA)
          {
            const bool isV6 = msg.questions[0].qtype == dns::qTypeAAAA;
            const bool isV4 = msg.questions[0].qtype == dns::qTypeA;
            llarp::service::Address addr;
            if (isV6 && !SupportsV6())
            {  // empty reply but not a NXDOMAIN so that client can retry IPv4
              msg.AddNSReply("localhost.loki.");
            }
            // on MacOS this is a typeA query
            else if (is_random_snode(msg))
            {
              if (auto random = co_await Router()->GetRandomGoodRouter())
              {
                msg.AddCNAMEReply(random->ToString(), 1);
                co_return co_await ReplyToSNodeDNSWhenReady(*random, std::move(msg), isV6);
              }
              else
                msg.AddNXReply();
            }
            else if (is_localhost_loki(msg))
            {
              const bool lookingForExit = msg.questions[0].Subdomains() == "exit";
              auto ip = GetIfAddr();
              if (ip.n)
              {
                if (lookingForExit)
                {
                  if (m_Endpoint->HasExit())
                  {
                    m_Endpoint->Exit().exitMap.ForEachEntry([&msg](const auto&, const auto& exit) {
                      msg.AddCNAMEReply(exit.ToString());
                    });
                    msg.AddINReply(net::ToHost(ip), isV6);
                  }
                  else
                  {
                    msg.AddNXReply();
                  }
                }
                else
                {
                  msg.AddCNAMEReply(m_Endpoint->GetIdentity().pub.Name(), 1);
                  msg.AddINReply(net::ToHost(ip), isV6);
                }
              }
              else
              {
                msg.AddNXReply();
              }
            }
            else if (addr.FromString(qname, ".loki"))
            {
              if (isV4 && SupportsV6())
              {
                msg.hdr_fields |= dns::flags_QR | dns::flags_AA | dns::flags_RA;
              }
              else
              {
                co_return co_await ReplyToLokiDNSWhenReady(addr, std::move(msg), isV6);
              }
            }
            else if (addr.FromString(qname, ".snode"))
            {
              if (isV4 && SupportsV6())
              {
                msg.hdr_fields |= dns::flags_QR | dns::flags_AA | dns::flags_RA;
              }
              else
              {
                const RouterID snode{addr.data()};
                co_return co_await ReplyToSNodeDNSWhenReady(snode, std::move(msg), isV6);
              }
            }
            else if (service::NameIsValid(lnsName))
            {
              auto maybe = co_await m_Endpoint->LookupNameAsync(lnsName);
              co_return co_await ownActor.invoke(
                  [this,
                   &maybe,
                   &lnsName,
                   &msg,
                   &ReplyToSNodeDNSWhenReady,
                   &ReplyToLokiDNSWhenReady,
                   &isV6]() -> runtime::Task<std::optional<dns::Message>> {
                    if (not maybe.has_value())
                    {
                      log::warning(logcat, "{} lns name {} not resolved", Name(), lnsName);
                      msg.AddNXReply();
                      co_return msg;
                    }
                    if (auto* ptr = std::get_if<RouterID>(&*maybe))
                      co_return co_await ReplyToSNodeDNSWhenReady(*ptr, std::move(msg), isV6);
                    if (auto* ptr = std::get_if<service::Address>(&*maybe))
                      co_return co_await ReplyToLokiDNSWhenReady(*ptr, std::move(msg), isV6);
                    co_return std::nullopt;
                  });
            }
            else
              msg.AddNXReply();

            co_return msg;
          }
          else if (msg.questions[0].qtype == dns::qTypePTR)
          {
            // reverse dns
            if (auto ip = dns::DecodePTR(msg.questions[0].qname))
            {
              if (auto maybe = ObtainAddrForIP(net::ToNet(*ip)))
              {
                var::visit([&msg](auto&& result) { msg.AddAReply(result.ToString()); }, *maybe);
                co_return msg;
              }
            }

            msg.AddNXReply();
            co_return msg;
          }
          else if (msg.questions[0].qtype == dns::qTypeSRV)
          {
            auto srv_for = msg.questions[0].Subdomains();
            auto name = msg.questions[0].qname;
            if (is_localhost_loki(msg))
            {
              msg.AddSRVReply(m_Endpoint->IntroSetState().introSet.GetMatchingSRVRecords(srv_for));
              co_return msg;
            }
            auto records = co_await m_Endpoint->LookupServiceAsync(name, srv_for);
            co_return co_await ownActor.invoke([&records, &msg]() -> std::optional<dns::Message> {
              if (records.empty())
              {
                msg.AddNXReply();
              }
              else
              {
                msg.AddSRVReply(records);
              }
              return msg;
            });
          }
          else
          {
            msg.AddNXReply();
            co_return msg;
          }
        });
  }

  void
  TunEndpoint::ResetInternalState()
  {
    m_Endpoint->BaseResetInternalState();
  }

  bool
  TunEndpoint::SupportsV6() const
  {
    return m_UseV6;
  }

  // FIXME: pass in which question it should be addressing
  bool
  TunEndpoint::ShouldHookDNSMessage(const dns::Message& msg) const
  {
    llarp::service::Address addr;
    if (msg.questions.size() == 1)
    {
      /// hook every .loki
      if (msg.questions[0].HasTLD(".loki"))
        return true;
      /// hook every .snode
      if (msg.questions[0].HasTLD(".snode"))
        return true;
      // hook any ranges we own
      if (msg.questions[0].qtype == llarp::dns::qTypePTR)
      {
        if (auto maybe = dns::DecodePTR(msg.questions[0].qname))
        {
          auto ip = net::ToNet(*maybe);
          return m_OurRange.Contains(ip) or ip == m_OurIPv6;
        }
        return false;
      }
    }
    for (const auto& answer : msg.answers)
    {
      if (answer.HasCNameForTLD(".loki"))
        return true;
      if (answer.HasCNameForTLD(".snode"))
        return true;
    }
    return false;
  }

  bool
  TunEndpoint::MapAddress(const service::Address& addr, net::ipv6addr_t ip, bool SNode)
  {
    auto itr = m_IPToAddr.find(ip);
    if (itr != m_IPToAddr.end())
    {
      log::warning(logcat, "{} already mapped to {}", ip, service::Address(itr->second).ToString());
      return false;
    }
    log::info(logcat, "{} map {} to {}", Name(), addr.ToString(), ip);

    m_IPToAddr[ip] = addr.as_array();
    m_AddrToIP[addr.as_array()] = ip;
    m_SNodes[addr.as_array()] = SNode;
    MarkIPActiveForever(ip);
    MarkAddressOutbound(addr);
    return true;
  }

  std::string
  TunEndpoint::GetIfName() const
  {
    return m_IfName;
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
    m_PendingUserPackets.tryPushBack(std::move(pkt));
    if (not m_UserPacketDrainScheduled.exchange(true, std::memory_order_seq_cst))
    {
      auto& ownActor = actor();
      ownActor.dispatch(
          [weak = weak_from_this(),
           router = std::move(pkt_router)]() mutable -> runtime::Task<void> {
            auto self = weak.lock();
            if (not self)
              co_return;
            co_await self->DrainUserPacketsAsync(std::move(router));
          });
    }
  }

  runtime::Task<void>
  TunEndpoint::DrainUserPacketsAsync(std::shared_ptr<vpn::PacketRouter> pkt_router)
  {
    auto self = shared_from_this();
    auto& ownActor = actor();
    co_await ownActor.invoke([this, &pkt_router]() {
      while (true)
      {
        while (auto maybe = m_PendingUserPackets.tryPopFront())
          pkt_router->HandleIPPacket(std::move(*maybe));

        m_UserPacketDrainScheduled.store(false, std::memory_order_seq_cst);
        if (m_PendingUserPackets.empty())
          return;
        if (m_UserPacketDrainScheduled.exchange(true, std::memory_order_seq_cst))
          return;
      }
    });
  }

  runtime::Task<void>
  TunEndpoint::RunTunPacketLoop(
      runtime::AsyncGenerator<net::IPPacket> packets,
      std::shared_ptr<vpn::NetworkInterface> netif,
      std::shared_ptr<vpn::PacketRouter> pkt_router,
      std::weak_ptr<TunEndpoint> weak_self)
  {
    while (auto pkt = co_await packets.next())
    {
      auto self = weak_self.lock();
      if (not self)
        co_return;
      pkt->reply_sink = netif;
      self->QueueIPPacket(pkt_router, std::move(*pkt));
    }
  }

  runtime::Task<void>
  TunEndpoint::ResetDNSModeOnLoop(EventLoop_ptr loop, AbstractRouter* router)
  {
    co_await loop->schedule_soon();
    if (not loop->inEventLoop())
      co_return;
    router->routePoker()->SetDNSMode(false);
  }

  bool
  TunEndpoint::SetupTun()
  {
    m_NextIP = net::ToHost(m_OurIP);
    m_MaxIP = m_OurRange.HighestAddr();
    log::info(logcat, "{} set {} to have address {}", Name(), m_IfName, m_OurIP);
    log::info(logcat, "{} allocated up to {} on range {}", Name(), m_MaxIP, m_OurRange);

    const service::Address ourAddr = m_Endpoint->GetIdentity().pub.Addr();

    if (not MapAddress(ourAddr, GetIfAddr(), false))
    {
      return false;
    }

    vpn::InterfaceInfo info;
    info.addrs.emplace_back(m_OurRange);

    if (m_BaseV6Address)
    {
      IPRange v6range = m_OurRange;
      v6range.addr = (*m_BaseV6Address) | m_OurRange.addr;
      log::info(logcat, "{} using v6 range: {}", Name(), v6range);
      info.addrs.emplace_back(v6range, AF_INET6);
    }

    info.ifname = m_IfName;

    log::info(logcat, "{} setting up network...", Name());

    try
    {
      m_NetIf = Router()->GetVPNPlatform()->CreateInterface(std::move(info), Router());
    }
    catch (std::exception& ex)
    {
      log::error(logcat, "{} failed to set up network interface: {}", Name(), ex.what());
      return false;
    }

    m_IfName = m_NetIf->Info().ifname;
    log::info(logcat, "{} got network interface {} fd={}", Name(), m_IfName, m_NetIf->PollFD());

    Router()->loop()->spawn(RunTunPacketLoop(
        Router()->loop()->add_network_interface(m_NetIf),
        m_NetIf,
        m_PacketRouter,
        weak_from_this()));

    m_OurIPv6 = net::ipv6addr_t::from_host(
        llarp::uint128_t{
            0xfd2e'6c6f'6b69'0000, net::ToHost(llarp::net::TruncateV6(m_OurRange.addr)).h});

    if (auto maybe = m_router->Net().GetInterfaceIPv6Address(m_IfName))
    {
      m_OurIPv6 = *maybe;
      log::info(logcat, "{} has ipv6 address {}", Name(), m_OurIPv6);
    }

    if (not MapAddress(ourAddr, m_OurIPv6, false))
      return false;

    log::info(logcat, "{} setting up dns...", Name());
    SetupDNS();
    Loop()->spawn(ResetDNSModeOnLoop(Loop(), m_router));
    return HasAddress(ourAddr.as_array());
  }

  std::unordered_map<std::string, std::string>
  TunEndpoint::NotifyParams() const
  {
    auto env = m_Endpoint->BaseNotifyParams();
    env.emplace("IP_ADDR", m_OurIP.ToString());
    env.emplace("IF_ADDR", m_OurRange.ToString());
    env.emplace("IF_NAME", m_IfName);
    std::string strictConnect;
    for (const auto& addr : m_StrictConnectAddrs)
      strictConnect += addr.ToString() + " ";
    env.emplace("STRICT_CONNECT_ADDRS", strictConnect);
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
    if (m_NetIf)
      m_NetIf->Stop();
    if (m_RawDNS)
      m_RawDNS->Stop();
    // save address map if applicable
    if (m_PersistAddrMapFile and not platform::is_android)
    {
      const auto& file = *m_PersistAddrMapFile;
      log::info(logcat, "{} saving address map to {}", Name(), file);
      if (auto maybe = util::OpenFileStream<fs::ofstream>(file, std::ios_base::binary))
      {
        std::map<std::string, std::string> addrmap;
        for (const auto& [ip, addr] : m_IPToAddr)
        {
          if (not m_SNodes.at(addr))
          {
            const service::Address a{addr};
            if (HasInboundConvo(a))
              addrmap[ip.ToString()] = a.ToString();
          }
        }
        const auto data = llarp::bt_serialize(addrmap);
        maybe->write(data.data(), data.size());
      }
    }
    if (m_DNS)
      m_DNS->Stop();
    return m_Endpoint->BaseStop();
  }

  std::optional<service::Address>
  TunEndpoint::ObtainExitAddressFor(
      net::ipv6addr_t ip,
      std::function<service::Address(std::unordered_set<service::Address>)> exitSelectionStrat)
  {
    // is it already mapped? return the mapping
    if (auto itr = m_ExitIPToExitAddress.find(ip); itr != m_ExitIPToExitAddress.end())
      return itr->second;

    const auto& net = m_router->Net();
    const bool is_bogon = net.IsBogonIP(ip);
    // build up our candidates to choose

    std::unordered_set<service::Address> candidates;
    for (const auto& entry : m_Endpoint->Exit().exitMap.FindAllEntries(ip))
    {
      // in the event the exit's range is a bogon range, make sure the ip is located in that range
      // to allow it
      if ((is_bogon and net.IsBogonRange(entry.first) and entry.first.Contains(ip))
          or entry.first.Contains(ip))
        candidates.emplace(entry.second);
    }
    // no candidates? bail.
    if (candidates.empty())
      return std::nullopt;
    if (not exitSelectionStrat)
    {
      // default strat to random choice
      exitSelectionStrat = [](auto candidates) {
        auto itr = candidates.begin();
        std::advance(itr, llarp::randint() % candidates.size());
        return *itr;
      };
    }
    // map the exit and return the endpoint we mapped it to
    return m_ExitIPToExitAddress.emplace(ip, exitSelectionStrat(candidates)).first->second;
  }

  void
  TunEndpoint::HandleGotUserPacket(net::IPPacket pkt)
  {
    auto& ownActor = actor();
    net::ipv6addr_t dst, src;
    if (pkt.IsV4())
    {
      dst = pkt.dst4to6();
      src = pkt.src4to6();
    }
    else
    {
      dst = pkt.dstv6();
      src = pkt.srcv6();
    }

    if (m_Endpoint->Exit().enabled and pkt.IsV4())
    {
      dst = net::ExpandV4(net::TruncateV6(dst));
    }
    auto itr = m_IPToAddr.find(dst);
    if (itr == m_IPToAddr.end())
    {
      service::Address addr{};

      if (auto maybe = ObtainExitAddressFor(dst))
        addr = *maybe;
      else
      {
        // send icmp unreachable as we dont have any exits for this ip
        if (const auto icmp = pkt.MakeICMPUnreachable())
          HandleWriteIPPacket(icmp->ConstBuffer(), dst, src, 0);

        return;
      }
      const bool bringRoutePokerUp = not m_Endpoint->HasFlowToService(addr);
      pkt.ZeroSourceAddress();
      MarkAddressOutbound(addr);
      auto [pending_itr, started] = m_PendingExitSends.try_emplace(addr);
      pending_itr->second.bringRoutePokerUp =
          pending_itr->second.bringRoutePokerUp or bringRoutePokerUp;
      if (pending_itr->second.packets.size() >= MaxPendingPacketsPerDest)
        pending_itr->second.packets.pop_front();
      pending_itr->second.packets.emplace_back(std::move(pkt));
      if (started)
      {
        ownActor.dispatch([weak = weak_from_this(), addr]() -> runtime::Task<void> {
          auto self = weak.lock();
          if (not self)
            co_return;
          co_await self->SendPacketToExitAsync(addr);
        });
      }
      return;
    }
    std::variant<service::Address, RouterID> to;
    service::ProtocolType type;
    if (m_SNodes.at(itr->second))
    {
      to = RouterID{itr->second};
      type = service::ProtocolType::TrafficV4;
    }
    else
    {
      to = service::Address{itr->second};
      type = m_Endpoint->Exit().enabled and src != m_OurIP and src != m_OurIPv6
          ? service::ProtocolType::Exit
          : pkt.ServiceProtocol();
    }

    // prepare packet for insertion into network
    // this includes clearing IP addresses, recalculating checksums, etc
    // this does not happen for exits because the point is they don't rewrite addresses
    if (type != service::ProtocolType::Exit)
    {
      if (pkt.IsV4())
        pkt.UpdateIPv4Address({0}, {0});
      else
        pkt.UpdateIPv6Address({0}, {0});
    }
    // try sending it on an existing convotag
    // this succeds for inbound convos, probably.
    if (auto maybe = GetBestConvoTagFor(to))
    {
      auto raw = pkt.steal();
      if (SendToOrQueue(*maybe, raw, type))
      {
        MarkIPActive(dst);
        return;
      }
      pkt = net::IPPacket{std::move(raw)};
    }
    // try establishing a path to this guy
    // will fail if it's an inbound convo
    auto [pending_itr, started] = m_PendingEnsureSends.try_emplace(to);
    if (pending_itr->second.size() >= MaxPendingPacketsPerDest)
      pending_itr->second.pop_front();
    pending_itr->second.push_back(PendingEnsureSend{std::move(pkt), type, dst});
    if (started)
    {
      ownActor.dispatch([weak = weak_from_this(), to]() -> runtime::Task<void> {
        auto self = weak.lock();
        if (not self)
          co_return;
        co_await self->EnsureAndSendPacketAsync(to);
      });
    }
  }

  runtime::Task<void>
  TunEndpoint::SendPacketToExitAsync(service::Address addr)
  {
    auto self = shared_from_this();
    const bool ensured =
        (co_await m_Endpoint->EnsurePathToService(addr, PathAlignmentTimeout())) != nullptr;
    auto& ownActor = actor();

    auto findReadySession = [this, &addr]() -> service::OutboundContext* {
      auto [first, last] = m_Endpoint->SessionState().remoteSessions.equal_range(addr);
      for (auto itr = first; itr != last; ++itr)
      {
        if (itr->second and itr->second->ReadyToSend())
          return itr->second.get();
      }
      return nullptr;
    };

    std::optional<PendingExitSend> pending;
    co_await ownActor.invoke([this, &addr, ensured, &pending, &findReadySession]() {
      auto itr = m_PendingExitSends.find(addr);
      if (itr == m_PendingExitSends.end())
        return;
      auto taken = std::move(itr->second);
      m_PendingExitSends.erase(itr);
      if (not ensured)
      {
        log::warning(
            logcat,
            "cannot ensure path to exit {} so we drop {} packets",
            addr,
            taken.packets.size());
        return;
      }
      if (taken.bringRoutePokerUp)
      {
        pending = std::move(taken);
        return;
      }
      auto* live_ctx = findReadySession();
      if (not live_ctx)
      {
        log::warning(
            logcat,
            "exit session to {} gone before sending, dropping {} packets",
            addr,
            taken.packets.size());
        return;
      }
      for (auto& pkt : taken.packets)
        live_ctx->SendPacketToRemote(pkt.steal(), service::ProtocolType::Exit);
    });
    if (not pending)
      co_return;

    co_await Router()->routePoker()->Up();
    co_await ownActor.invoke([&addr, &pending, &findReadySession]() {
      auto* live_ctx = findReadySession();
      if (not live_ctx)
      {
        log::warning(
            logcat,
            "exit session to {} gone after RoutePoker::Up(), dropping {} packets",
            addr,
            pending->packets.size());
        return;
      }
      for (auto& pkt : pending->packets)
        live_ctx->SendPacketToRemote(pkt.steal(), service::ProtocolType::Exit);
    });
  }

  runtime::Task<void>
  TunEndpoint::EnsureAndSendPacketAsync(std::variant<service::Address, RouterID> to)
  {
    auto self = shared_from_this();
    auto maybe = co_await m_Endpoint->EnsurePathTo(to, PathAlignmentTimeout());
    auto& ownActor = actor();
    co_await ownActor.invoke([this, &to, &maybe]() {
      auto itr = m_PendingEnsureSends.find(to);
      if (itr == m_PendingEnsureSends.end())
        return;
      auto queue = std::move(itr->second);
      m_PendingEnsureSends.erase(itr);
      if (not maybe)
        maybe = GetBestConvoTagFor(to);
      if (not maybe)
      {
        var::visit(
            [this, count = queue.size()](auto&& addr) {
              log::warning(
                  logcat,
                  "{} failed to ensure path to {} no convo tag found, dropping {} packets",
                  Name(),
                  addr,
                  count);
            },
            to);
        return;
      }
      for (auto& item : queue)
      {
        if (SendToOrQueue(*maybe, item.pkt.steal(), item.type))
        {
          MarkIPActive(item.dst);
        }
        else
        {
          var::visit(
              [this](auto&& addr) {
                log::warning(logcat, "{} failed to send to {}, SendToOrQueue failed", Name(), addr);
              },
              to);
        }
      }
    });
  }

  bool
  TunEndpoint::ShouldAllowTraffic(const net::IPPacket& pkt) const
  {
    if (const auto exitPolicy = GetExitPolicy())
    {
      if (not exitPolicy->AllowsTraffic(pkt))
        return false;
    }

    return true;
  }

  bool
  TunEndpoint::HandleInboundPacket(
      const service::ConvoTag tag,
      std::span<const byte_t> buf,
      service::ProtocolType t,
      uint64_t seqno)
  {
    log::trace(logcat, "Inbound {} packet ({}B) on convo {}", t, buf.size(), tag);
    if (t == service::ProtocolType::QUIC)
      return false;
    if (t != service::ProtocolType::TrafficV4 && t != service::ProtocolType::TrafficV6
        && t != service::ProtocolType::Exit)
      return false;
    net::IPPacket pkt;
    if (not pkt.Load(buf))
      return false;
    return HandleInboundIPPacket(tag, std::move(pkt), t, seqno);
  }

  bool
  TunEndpoint::HandleInboundPacket(
      const service::ConvoTag tag,
      std::vector<byte_t>&& buf,
      service::ProtocolType t,
      uint64_t seqno)
  {
    log::trace(logcat, "Inbound {} packet ({}B) on convo {}", t, buf.size(), tag);
    if (t == service::ProtocolType::QUIC)
      return false;
    if (t != service::ProtocolType::TrafficV4 && t != service::ProtocolType::TrafficV6
        && t != service::ProtocolType::Exit)
      return false;
    net::IPPacket pkt{std::move(buf)};
    if (pkt.empty())
      return false;
    return HandleInboundIPPacket(tag, std::move(pkt), t, seqno);
  }

  bool
  TunEndpoint::HandleInboundIPPacket(
      const service::ConvoTag tag, net::IPPacket pkt, service::ProtocolType t, uint64_t seqno)
  {
    std::variant<service::Address, RouterID> addr;
    if (auto maybe = m_Endpoint->GetEndpointWithConvoTag(tag))
    {
      addr = *maybe;
    }
    else
      return false;
    net::ipv6addr_t src, dst;

    if (m_Endpoint->Exit().enabled)
    {
      // exit side from exit

      // check packet against exit policy and if as needed
      if (not ShouldAllowTraffic(pkt))
        return false;

      src = ObtainIPForAddr(addr);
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
        // non exit traffic on exit
        dst = m_OurIP;
      }
    }
    else if (t == service::ProtocolType::Exit)
    {
      // client side exit traffic from exit
      if (pkt.IsV4())
      {
        dst = m_OurIP;
        src = pkt.src4to6();
      }
      else if (pkt.IsV6())
      {
        dst = m_OurIPv6;
        src = pkt.srcv6();
      }
      // find what exit we think this should be for
      service::Address fromAddr{};
      if (const auto* ptr = std::get_if<service::Address>(&addr))
      {
        fromAddr = *ptr;
      }
      else  // don't allow snode
        return false;
      // make sure the mapping matches
      if (auto itr = m_ExitIPToExitAddress.find(src); itr != m_ExitIPToExitAddress.end())
      {
        if (itr->second != fromAddr)
          return false;
      }
      else
        return false;
    }
    else
    {
      // snapp traffic
      src = ObtainIPForAddr(addr);
      dst = m_OurIP;
    }
    WriteIPPacket(std::move(pkt), src, dst, seqno);
    return true;
  }

  bool
  TunEndpoint::WriteIPPacket(
      net::IPPacket pkt, net::ipv6addr_t src, net::ipv6addr_t dst, uint64_t seqno)
  {
    if (pkt.IsV4())
    {
      pkt.UpdateIPv4Address(net::TruncateV6(src), net::TruncateV6(dst));
    }
    else if (pkt.IsV6())
    {
      pkt.UpdateIPv6Address(src, dst);
    }
    auto& ownActor = actor();
    if (ownActor.on_actor() and m_NetIf and m_NetworkToUserPktQueue.empty())
    {
      m_NetIf->WritePacket(pkt);
      return true;
    }
    WritePacket write;
    write.src = src;
    write.seqno = seqno;
    write.pkt = std::move(pkt);
    m_NetworkToUserPktQueue.push_back(std::move(write));
    // wake up so we ensure that all packets are written to user
    m_Endpoint->TriggerPump();
    return true;
  }

  bool
  TunEndpoint::HandleWriteIPPacket(
      std::span<const byte_t> b, net::ipv6addr_t src, net::ipv6addr_t dst, uint64_t seqno)
  {
    net::IPPacket pkt;
    if (!pkt.Load(b))
    {
      return false;
    }
    return WriteIPPacket(std::move(pkt), src, dst, seqno);
  }

  net::ipv6addr_t
  TunEndpoint::GetIfAddr() const
  {
    return m_OurIP;
  }

  net::ipv6addr_t
  TunEndpoint::ObtainIPForAddr(std::variant<service::Address, RouterID> addr)
  {
    llarp_time_t now = m_Endpoint->Now();
    net::ipv6addr_t nextIP = {0};
    AlignedBuffer<32> ident{};
    bool snode = false;

    var::visit([&ident](auto&& val) { std::ranges::copy(val, ident.data()); }, addr);

    if (std::get_if<RouterID>(&addr))
    {
      snode = true;
    }

    {
      // previously allocated address
      auto itr = m_AddrToIP.find(ident);
      if (itr != m_AddrToIP.end())
      {
        // mark ip active
        MarkIPActive(itr->second);
        return itr->second;
      }
    }
    // allocate new address
    if (m_NextIP < net::ToHost(m_MaxIP))
    {
      do
      {
        nextIP = net::ToNet(++m_NextIP);
      } while (m_IPToAddr.find(nextIP) != m_IPToAddr.end() && m_NextIP < net::ToHost(m_MaxIP));
      if (net::ToHost(nextIP) < net::ToHost(m_MaxIP))
      {
        m_AddrToIP[ident] = nextIP;
        m_IPToAddr[nextIP] = ident;
        m_SNodes[ident] = snode;
        var::visit(
            [&](auto&& remote) { log::info(logcat, "{} mapped {} to {}", Name(), remote, nextIP); },
            addr);
        MarkIPActive(nextIP);
        return nextIP;
      }
    }

    // we are full
    // expire least active ip
    // TODO: prevent DoS
    bool found = false;
    net::ipv6addr_t oldest_ip{};
    llarp_time_t oldest_age = 0s;

    // find oldest entry
    for (const auto& [ip, last_active] : m_IPActivity)
    {
      if (last_active <= now)
      {
        const auto age = now - last_active;
        if (not found || age > oldest_age)
        {
          found = true;
          oldest_ip = ip;
          oldest_age = age;
        }
      }
    }
    if (not found)
    {
      log::warning(logcat, "{} IP pool exhausted with no evictable entries", Name());
      return net::ipv6addr_t{};
    }
    // remap address
    if (auto old_itr = m_IPToAddr.find(oldest_ip); old_itr != m_IPToAddr.end())
    {
      m_AddrToIP.erase(old_itr->second);
      m_SNodes.erase(old_itr->second);
    }
    m_IPToAddr[oldest_ip] = ident;
    m_AddrToIP[ident] = oldest_ip;
    m_SNodes[ident] = snode;
    nextIP = oldest_ip;

    // mark ip active
    m_IPActivity[nextIP] = std::max(m_IPActivity[nextIP], now);

    return nextIP;
  }

  bool
  TunEndpoint::HasRemoteForIP(net::ipv6addr_t ip) const
  {
    return m_IPToAddr.find(ip) != m_IPToAddr.end();
  }

  void
  TunEndpoint::MarkIPActive(net::ipv6addr_t ip)
  {
    log::debug(logcat, "{} address {} is active", Name(), ip);
    m_IPActivity[ip] = std::max(m_Endpoint->Now(), m_IPActivity[ip]);
  }

  void
  TunEndpoint::MarkIPActiveForever(net::ipv6addr_t ip)
  {
    m_IPActivity[ip] = llarp_time_t::max();
  }

  TunEndpoint::~TunEndpoint() = default;

  vpn::NetworkInterface*
  TunEndpoint::GetVPNInterface()
  {
    return m_NetIf.get();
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
    return m_DNS;
  }

  bool
  TunEndpoint::HasIfAddr() const
  {
    return true;
  }

  std::optional<net::TrafficPolicy>
  TunEndpoint::GetExitPolicy() const
  {
    return m_TrafficPolicy;
  }

  std::set<IPRange>
  TunEndpoint::GetOwnedRanges() const
  {
    return m_OwnedRanges;
  }

  llarp_time_t
  TunEndpoint::PathAlignmentTimeout() const
  {
    return m_PathAlignmentTimeout;
  }

  bool
  TunEndpoint::HasAddress(const AlignedBuffer<32>& addr) const
  {
    return m_AddrToIP.find(addr) != m_AddrToIP.end();
  }

}  // namespace llarp::handlers
