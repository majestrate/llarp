#include <llarp/handlers/tun_dns.hpp>

#include <llarp/dns/dns.hpp>
#include <llarp/handlers/tun.hpp>
#include <llarp/handlers/tun_addr_map.hpp>
#include <llarp/router/abstractrouter.hpp>
#include <llarp/router/route_poker.hpp>
#include <llarp/service/context.hpp>
#include <llarp/service/endpoint.hpp>
#include <llarp/service/endpoint_exit.hpp>
#include <llarp/service/endpoint_introset.hpp>
#include <llarp/service/identity.hpp>
#include <llarp/service/name.hpp>
#include <llarp/util/logging.hpp>
#include <llarp/util/str.hpp>
#include <llarp/vpn/packet_router.hpp>
#include <llarp/vpn/platform.hpp>

#include <array>
#include <iterator>
#include <span>
#include <string>
#include <utility>
#include <variant>

namespace llarp::handlers::tun
{
  static auto logcat = log::Cat("tun");

  namespace
  {
    /// Intercepts DNS IP packets on platforms where binding to a low port isn't viable.
    class DnsInterceptor : public dns::PacketSource_Base
    {
      std::shared_ptr<vpn::IPacketSink> m_Sink;
      net::ipaddr_t m_OurIP;
      std::vector<SockAddr> m_Upstreams;

     public:
      explicit DnsInterceptor(
          std::shared_ptr<vpn::IPacketSink> sink, net::ipaddr_t ourIP, llarp::DnsConfig conf)
          : m_Sink{std::move(sink)}
          , m_OurIP{std::move(ourIP)}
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
      Stop() override
      {}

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

    class DNS final : public dns::Server
    {
      std::shared_ptr<DnsInterceptor> m_Interceptor;
      net::ipaddr_t m_OurIP;
      std::weak_ptr<TunEndpoint> m_Endpoint;

     public:
      std::shared_ptr<dns::PacketSource_Base> PacketSource;

      ~DNS() override = default;

      explicit DNS(const std::shared_ptr<TunEndpoint>& ep, const llarp::DnsConfig& conf)
          : dns::Server{ep->Router()->loop(), ep->Router()->logicActor(), conf, 0}
          , m_OurIP{ep->GetIfAddr()}
          , m_Endpoint{ep}
      {}

      class ReplySink final : public vpn::IPacketSink
      {
        std::weak_ptr<TunEndpoint> m_Endpoint;

       public:
        explicit ReplySink(std::weak_ptr<TunEndpoint> ep) : m_Endpoint{std::move(ep)}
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
            std::make_shared<ReplySink>(m_Endpoint), m_OurIP, conf);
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

    bool
    is_random_snode(const dns::Message& msg)
    {
      return msg.questions[0].IsName("random.snode");
    }

    bool
    is_localhost_loki(const dns::Message& msg)
    {
      return msg.questions[0].IsLocalhost();
    }

    dns::Message&
    clear_dns_message(dns::Message& msg)
    {
      msg.authorities.resize(0);
      msg.additional.resize(0);
      msg.answers.resize(0);
      msg.hdr_fields &= ~static_cast<uint16_t>(dns::flags_RCODENameError);
      return msg;
    }

    template <typename Addr_t, typename Endpoint_t>
    void
    PopulateDNSReply(
        TunEndpoint& tun, Addr_t addr, Endpoint_t ctx, dns::Message& query, bool sendIPv6)
    {
      if (ctx)
      {
        auto ip = tun.ObtainIPForAddr(addr);
        query.answers.clear();
        query.AddINReply(net::ToHost(ip), sendIPv6);
      }
      else
      {
        query.AddNXReply();
      }
    }
  }  // namespace

  void
  DNSManager::SetupDNS(
      const std::shared_ptr<TunEndpoint>& tun,
      vpn::PacketRouter& packetRouter,
      AbstractRouter* router,
      const EventLoop_ptr& loop,
      unsigned int interfaceIndex)
  {
    std::weak_ptr<TunEndpoint> weakTun = tun;
    if (dnsConfig.m_raw_dns)
    {
      auto tunDns = std::make_shared<DNS>(tun, dnsConfig);
      dns = tunDns;

      packetRouter.AddUDPHandler(huint16_t{53}, [weakTun, tunDns](net::IPPacket pkt) {
        auto self = weakTun.lock();
        if (not self)
          return;
        auto& ownActor = self->actor();
        ownActor.dispatch(
            [weakTun, dnsSrv = tunDns, p = std::move(pkt)]() mutable -> runtime::Task<void> {
              auto ep = weakTun.lock();
              if (not ep)
                co_return;
              auto dnsPktSrc = dnsSrv->PacketSource;
              if (const auto& reply = p.reply_sink)
                dnsPktSrc = std::make_shared<dns::PacketSource_Wrapper>(dnsPktSrc, reply);
              const auto dst = p.dst();
              const auto src = p.src();
              if (auto l4 = p.L4Buffer())
              {
                if (co_await dnsSrv->MaybeHandlePacket(std::move(dnsPktSrc), dst, src, *l4))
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
      auto& logicActor = router->logicActor();
      dns = std::make_shared<dns::Server>(loop, logicActor, dnsConfig, interfaceIndex);
    }

    dns->AddResolver(weakTun);
    dns->Start();

    if (dnsConfig.m_raw_dns and rawDNS)
      rawDNS->Start();
  }

  void
  DNSManager::Stop()
  {
    if (rawDNS)
      rawDNS->Stop();
    if (dns)
      dns->Stop();
  }

  void
  DNSManager::Reset()
  {
    if (dns)
      dns->Reset();
  }

  void
  DNSManager::ReconfigureDNS(std::vector<SockAddr> servers)
  {
    if (dnsConfig.m_raw_dns)
    {
      if (auto* tundns = dynamic_cast<DNS*>(dns.get()))
        tundns->SetUpstreams(servers);
    }

    if (dns)
    {
      for (auto weak : dns->GetAllResolvers())
      {
        if (auto ptr = weak.lock())
          ptr->ResetResolver(servers);
      }
    }
  }

  bool
  DNSManager::ShouldHookDNSMessage(const dns::Message& msg, const AddressMap& addrMap) const
  {
    if (msg.questions.size() == 1)
    {
      if (msg.questions[0].HasTLD(".loki"))
        return true;
      if (msg.questions[0].HasTLD(".snode"))
        return true;
      if (msg.questions[0].qtype == llarp::dns::qTypePTR)
      {
        if (auto maybe = dns::DecodePTR(msg.questions[0].qname))
        {
          auto ip = net::ToNet(*maybe);
          return addrMap.ourRange.Contains(ip) or ip == addrMap.ourIPv6;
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

  runtime::Task<bool>
  DNSManager::MaybeHookDNS(
      std::shared_ptr<TunEndpoint> tun,
      std::shared_ptr<dns::PacketSource_Base> source,
      const dns::Message& query,
      const SockAddr& to,
      const SockAddr& from,
      const AddressMap& addrMap)
  {
    if (not ShouldHookDNSMessage(query, addrMap))
      co_return false;

    auto job = std::make_shared<dns::QueryJob>(std::move(source), query, to, from);
    auto& ownActor = tun->actor();
    std::weak_ptr<TunEndpoint> weak = tun;
    ownActor.dispatch([weak, job = std::move(job), q = query]() mutable -> runtime::Task<void> {
      auto self = weak.lock();
      if (not self)
        co_return;
      co_await self->DispatchHookedDNS(std::move(job), std::move(q));
    });
    co_return true;
  }

  runtime::Task<void>
  DNSManager::DispatchHookedDNS(
      std::shared_ptr<TunEndpoint> tun, std::shared_ptr<dns::QueryJob> job, dns::Message query)
  {
    if (auto reply = co_await tun->HandleHookedDNSMessage(std::move(query)))
    {
      auto buf = reply->ToBuffer();
      co_await job->SendReply(buf);
      tun->Router()->TriggerPump();
    }
    else
    {
      co_await job->Cancel();
    }
  }

  runtime::Task<std::optional<dns::Message>>
  DNSManager::HandleHookedDNSMessage(
      std::shared_ptr<TunEndpoint> tun,
      service::Endpoint& endpoint,
      service::Context* context,
      AbstractRouter* router,
      AddressMap& addrMap,
      bool supportsV6,
      llarp_time_t alignmentTimeout,
      dns::Message msg)
  {
    auto& ownActor = endpoint.actor();
    co_return co_await ownActor.invoke(
        [tun, &endpoint, context, router, &addrMap, supportsV6, alignmentTimeout, &ownActor, &msg]()
            -> runtime::Task<std::optional<dns::Message>> {
          auto replyToSNode = [&tun, &endpoint, &ownActor](
                                  RouterID snode,
                                  dns::Message replyMsg,
                                  bool isV6) -> runtime::Task<std::optional<dns::Message>> {
            auto [s, tag] = co_await endpoint.EnsurePathToSNode(snode);
            co_return co_await ownActor.invoke(
                [&tun, &snode, &s, &replyMsg, &isV6]() -> std::optional<dns::Message> {
                  PopulateDNSReply(*tun, snode, s, replyMsg, isV6);
                  return replyMsg;
                });
          };

          auto replyToLoki = [&tun, &endpoint, &ownActor, alignmentTimeout](
                                 service::Address addr,
                                 dns::Message replyMsg,
                                 bool isV6) -> runtime::Task<std::optional<dns::Message>> {
            if (endpoint.HasInboundConvo(addr))
            {
              PopulateDNSReply(*tun, addr, tun.get(), replyMsg, isV6);
              co_return replyMsg;
            }
            endpoint.MarkAddressOutbound(addr);
            auto* ctx = co_await endpoint.EnsurePathToService(addr, alignmentTimeout);
            co_return co_await ownActor.invoke(
                [&tun, &addr, ctx, &replyMsg, &isV6]() -> std::optional<dns::Message> {
                  PopulateDNSReply(*tun, addr, ctx, replyMsg, isV6);
                  return replyMsg;
                });
          };

          if (not msg.answers.empty())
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
              co_return co_await replyToSNode(addr, clear_dns_message(msg), false);
            }
            if (answer.HasCNameForTLD(".loki"))
            {
              std::vector<byte_t> raw{answer.rData.begin(), answer.rData.end()};
              std::span<byte_t> buf{raw};
              auto qname = dns::DecodeName(buf, true);
              if (not qname)
                co_return std::nullopt;
              service::Address addr;
              if (not addr.FromString(*qname))
                co_return std::nullopt;
              co_return co_await replyToLoki(addr, clear_dns_message(msg), false);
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
              auto found = co_await router->LookupRouter(snode);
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
                  try
                  {
                    msg.AddTXTReply(std::move(recs));
                  }
                  catch (const std::length_error&)
                  {
                    msg.AddServFail();
                  }
                }
                return msg;
              });
            }
            if (msg.questions[0].IsLocalhost() and msg.questions[0].HasSubdomains())
            {
              const auto subdomain = msg.questions[0].Subdomains();
              if (subdomain == "exit")
              {
                if (endpoint.HasExit())
                {
                  std::string s;
                  endpoint.Exit().exitMap.ForEachEntry([&s](const auto& range, const auto& exit) {
                    fmt::format_to(std::back_inserter(s), "{}={}; ", range, exit);
                  });
                  try
                  {
                    msg.AddTXTReply(std::move(s));
                  }
                  catch (const std::length_error&)
                  {
                    msg.AddServFail();
                  }
                }
                else
                {
                  msg.AddNXReply();
                }
              }
              else if (subdomain == "netid")
              {
                try
                {
                  msg.AddTXTReply(fmt::format("netid={};", router->rc().netID));
                }
                catch (const std::length_error&)
                {
                  msg.AddServFail();
                }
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
          if (msg.questions[0].qtype == dns::qTypeMX)
          {
            service::Address addr;
            if (addr.FromString(qname, ".loki") or addr.FromString(qname, ".snode")
                or is_random_snode(msg) or is_localhost_loki(msg))
            {
              msg.AddMXReply(qname, 1);
            }
            else if (service::NameIsValid(lnsName))
            {
              auto maybe = co_await endpoint.LookupNameAsync(lnsName);
              co_return co_await ownActor.invoke([&maybe, &msg]() -> std::optional<dns::Message> {
                if (maybe.has_value())
                  var::visit([&msg](auto&& value) { msg.AddMXReply(value.ToString(), 1); }, *maybe);
                else
                  msg.AddNXReply();
                return msg;
              });
            }
            else
            {
              msg.AddNXReply();
            }
            co_return msg;
          }
          if (msg.questions[0].qtype == dns::qTypeCNAME)
          {
            if (is_random_snode(msg))
            {
              if (auto random = co_await router->GetRandomGoodRouter())
                msg.AddCNAMEReply(random->ToString(), 1);
              else
                msg.AddNXReply();
            }
            else if (msg.questions[0].IsLocalhost() and msg.questions[0].HasSubdomains())
            {
              const auto subdomain = msg.questions[0].Subdomains();
              if (subdomain == "exit" and endpoint.HasExit())
              {
                endpoint.Exit().exitMap.ForEachEntry([&msg](const auto&, const auto& exit) {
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
              context->ForEachService(
                  [&msg, &counter](
                      const std::string&, const std::shared_ptr<service::Endpoint>& service) {
                    const service::Address addr = service->GetIdentity().pub.Addr();
                    msg.AddCNAMEReply(addr.ToString(), 1);
                    ++counter;
                    return true;
                  });
              if (counter == 0)
                msg.AddNXReply();
            }
            else
            {
              msg.AddNXReply();
            }
            co_return msg;
          }
          if (msg.questions[0].qtype == dns::qTypeA or msg.questions[0].qtype == dns::qTypeAAAA)
          {
            const bool isV6 = msg.questions[0].qtype == dns::qTypeAAAA;
            const bool isV4 = msg.questions[0].qtype == dns::qTypeA;
            service::Address addr;
            if (isV6 and not supportsV6)
            {
              msg.AddNSReply("localhost.loki.");
            }
            else if (is_random_snode(msg))
            {
              if (auto random = co_await router->GetRandomGoodRouter())
              {
                msg.AddCNAMEReply(random->ToString(), 1);
                co_return co_await replyToSNode(*random, std::move(msg), isV6);
              }
              msg.AddNXReply();
            }
            else if (is_localhost_loki(msg))
            {
              const bool lookingForExit = msg.questions[0].Subdomains() == "exit";
              auto ip = addrMap.ourIP;
              if (ip.n)
              {
                if (lookingForExit)
                {
                  if (endpoint.HasExit())
                  {
                    endpoint.Exit().exitMap.ForEachEntry([&msg](const auto&, const auto& exit) {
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
                  msg.AddCNAMEReply(endpoint.GetIdentity().pub.Name(), 1);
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
              if (isV4 and supportsV6)
                msg.hdr_fields |= dns::flags_QR | dns::flags_AA | dns::flags_RA;
              else
                co_return co_await replyToLoki(addr, std::move(msg), isV6);
            }
            else if (addr.FromString(qname, ".snode"))
            {
              if (isV4 and supportsV6)
                msg.hdr_fields |= dns::flags_QR | dns::flags_AA | dns::flags_RA;
              else
              {
                const RouterID snode{addr.data()};
                co_return co_await replyToSNode(snode, std::move(msg), isV6);
              }
            }
            else if (service::NameIsValid(lnsName))
            {
              auto maybe = co_await endpoint.LookupNameAsync(lnsName);
              co_return co_await ownActor.invoke(
                  [&endpoint, &maybe, &lnsName, &msg, &replyToSNode, &replyToLoki, &isV6]()
                      -> runtime::Task<std::optional<dns::Message>> {
                    if (not maybe.has_value())
                    {
                      log::warning(logcat, "{} lns name {} not resolved", endpoint.Name(), lnsName);
                      msg.AddNXReply();
                      co_return msg;
                    }
                    if (auto* ptr = std::get_if<RouterID>(&*maybe))
                      co_return co_await replyToSNode(*ptr, std::move(msg), isV6);
                    if (auto* ptr = std::get_if<service::Address>(&*maybe))
                      co_return co_await replyToLoki(*ptr, std::move(msg), isV6);
                    co_return std::nullopt;
                  });
            }
            else
            {
              msg.AddNXReply();
            }
            co_return msg;
          }
          if (msg.questions[0].qtype == dns::qTypePTR)
          {
            if (auto ip = dns::DecodePTR(msg.questions[0].qname))
            {
              if (auto maybe = addrMap.ObtainAddrForIP(net::ToNet(*ip)))
              {
                var::visit([&msg](auto&& result) { msg.AddAReply(result.ToString()); }, *maybe);
                co_return msg;
              }
            }
            msg.AddNXReply();
            co_return msg;
          }
          if (msg.questions[0].qtype == dns::qTypeSRV)
          {
            auto srvFor = msg.questions[0].Subdomains();
            auto name = msg.questions[0].qname;
            if (is_localhost_loki(msg))
            {
              msg.AddSRVReply(endpoint.IntroSetState().introSet.GetMatchingSRVRecords(srvFor));
              co_return msg;
            }
            auto records = co_await endpoint.LookupServiceAsync(name, srvFor);
            co_return co_await ownActor.invoke([&records, &msg]() -> std::optional<dns::Message> {
              if (records.empty())
                msg.AddNXReply();
              else
                msg.AddSRVReply(records);
              return msg;
            });
          }
          msg.AddNXReply();
          co_return msg;
        });
  }

  runtime::Task<void>
  DNSManager::ResetDNSModeOnLoop(EventLoop_ptr loop, AbstractRouter* router)
  {
    co_await loop->schedule_soon();
    if (not loop->inEventLoop())
      co_return;
    router->routePoker()->SetDNSMode(false);
  }

}  // namespace llarp::handlers::tun
