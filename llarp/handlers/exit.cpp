#include <llarp/util/alloc.h>
#include <llarp/handlers/exit.hpp>

#include <llarp/dns/dns.hpp>
#include <llarp/exit/policy.hpp>
#include <llarp/net/net.hpp>
#include <llarp/net/traffic_policy.hpp>
#include <llarp/path/path_context.hpp>
#include <llarp/router/abstractrouter.hpp>
#include <llarp/util/str.hpp>
#include <llarp/util/bits.hpp>

#include <llarp/router/i_rc_lookup_handler.hpp>

#include <cassert>
#include <llarp/service/protocol_type.hpp>

namespace llarp::handlers
{
  static auto logcat = log::Cat("exit");

  ExitEndpoint::ExitEndpoint(std::string name, AbstractRouter* r)
      : m_Router(r), m_Name(std::move(name))
  {
    m_ShouldInitTun = true;
    m_PermitExit = false;
  }

  ExitEndpoint::~ExitEndpoint()
  {
    m_Alive.reset();
    if (m_NetIf)
      m_NetIf->Stop();
    if (m_Resolver)
      m_Resolver->Stop();
  }

  runtime::Task<std::optional<EndpointBase::AddressVariant_t>>
  ExitEndpoint::LookupNameAsync(std::string)
  {
    // TODO: implement me
    co_return std::nullopt;
  }

  runtime::Task<std::vector<dns::SRVData>>
  ExitEndpoint::LookupServiceAsync(std::string, std::string)
  {
    // TODO: implement me
    co_return {};
  }

  std::optional<EndpointBase::AddressVariant_t>
  ExitEndpoint::GetEndpointWithConvoTag(service::ConvoTag tag) const
  {
    for (const auto& [pathID, pk] : m_Paths)
    {
      if (pathID.as_array() == tag.as_array())
        return RouterID{pk.data()};
    }
    for (const auto& [rid, session] : m_SNodeSessions)
    {
      const PathID_t pathID{tag.data()};
      if (session->GetPathByID(pathID))
        return rid;
    }
    return std::nullopt;
  }

  std::optional<service::ConvoTag>
  ExitEndpoint::GetBestConvoTagFor(AddressVariant_t addr) const
  {
    if (auto* rid = std::get_if<RouterID>(&addr))
    {
      service::ConvoTag tag{};
      auto visit = [&tag](exit::Endpoint* const ep) -> bool {
        if (not ep)
          return false;
        if (auto path = ep->GetCurrentPath())
          tag = service::ConvoTag{path->RXID().data()};
        return true;
      };
      if (VisitEndpointsFor(PubKey{rid->data()}, visit) and not tag.IsZero())
        return tag;
      auto itr = m_SNodeSessions.find(*rid);
      if (itr == m_SNodeSessions.end())
      {
        return std::nullopt;
      }
      if (auto path = itr->second->GetPathByRouter(*rid))
      {
        tag = service::ConvoTag{path->RXID().data()};
        return tag;
      }
      return std::nullopt;
    }
    return std::nullopt;
  }

  const EventLoop_ptr&
  ExitEndpoint::Loop()
  {
    return m_Router->loop();
  }

  bool
  ExitEndpoint::SendToOrQueue(
      service::ConvoTag tag, std::span<const byte_t> payload, service::ProtocolType type)
  {
    if (auto maybeAddr = GetEndpointWithConvoTag(tag))
    {
      if (std::holds_alternative<service::Address>(*maybeAddr))
        return false;
      if (auto* rid = std::get_if<RouterID>(&*maybeAddr))
      {
        for (auto [itr, end] = m_ActiveExits.equal_range(PubKey{*rid}); itr != end; ++itr)
        {
          if (not itr->second->LooksDead(Now()))
          {
            if (itr->second->QueueInboundTraffic(llarp::span_copy(payload), type))
              return true;
          }
        }

        if (not m_Router->PathToRouterAllowed(*rid))
          return false;

        auto& logicActor = m_Router->logicActor();
        logicActor.dispatch([this, r = *rid, pkt = llarp::span_copy(payload), type]() mutable {
          return SendPacketToSNodeAsync(r, std::move(pkt), type);
        });
      }
      return true;
    }
    return false;
  }

  runtime::Task<void>
  ExitEndpoint::SendPacketToSNodeAsync(
      RouterID rid, std::vector<byte_t> pkt, service::ProtocolType type)
  {
    std::weak_ptr<bool> alive{m_Alive};
    auto session = co_await ObtainSNodeSession(rid);
    if (not alive.lock())
      co_return;
    if (session and session->IsReady())
    {
      session->SendPacketToRemote(std::move(pkt), type);
    }
  }

  runtime::Task<std::optional<service::ConvoTag>>
  ExitEndpoint::EnsurePathTo(AddressVariant_t addr, llarp_time_t)
  {
    std::weak_ptr<bool> alive{m_Alive};
    if (std::holds_alternative<service::Address>(addr))
      co_return std::nullopt;
    if (auto* rid = std::get_if<RouterID>(&addr))
    {
      if (m_SNodeKeys.count(PubKey{*rid}) or m_Router->PathToRouterAllowed(*rid))
      {
        const RouterID routerID = *rid;
        auto session = co_await ObtainSNodeSession(routerID);
        if (not alive.lock())
          co_return std::nullopt;
        if (session and session->IsReady())
        {
          if (auto path = session->GetPathByRouter(routerID))
            co_return service::ConvoTag{path->RXID().as_array()};
        }
        co_return std::nullopt;
      }
      // probably a client
      co_return GetBestConvoTagFor(addr);
    }
    co_return std::nullopt;
  }

  bool
  ExitEndpoint::SupportsV6() const
  {
    return m_UseV6;
  }

  bool
  ExitEndpoint::ShouldHookDNSMessage(const dns::Message& msg) const
  {
    if (msg.questions.size() == 0)
      return false;
    // always hook ptr for ranges we own
    if (msg.questions[0].qtype == dns::qTypePTR)
    {
      if (auto ip = dns::DecodePTR(msg.questions[0].qname))
        return m_OurRange.Contains(net::ToNet(*ip));
      return false;
    }
    if (msg.questions[0].qtype == dns::qTypeA || msg.questions[0].qtype == dns::qTypeCNAME
        || msg.questions[0].qtype == dns::qTypeAAAA)
    {
      if (msg.questions[0].IsName("localhost.loki"))
        return true;
      if (msg.questions[0].HasTLD(".snode"))
        return true;
    }
    return false;
  }

  runtime::Task<void>
  ExitEndpoint::DispatchHookedDNS(std::shared_ptr<dns::QueryJob> job, dns::Message query)
  {
    std::weak_ptr<bool> alive{m_Alive};
    if (auto reply = co_await HandleHookedDNSMessage(std::move(query)))
    {
      if (alive.lock())
      {
        auto buf = reply->ToBuffer();
        co_await job->SendReply(buf);
      }
    }
    else
      co_await job->Cancel();
  }

  runtime::Task<bool>
  ExitEndpoint::MaybeHookDNS(
      std::shared_ptr<dns::PacketSource_Base> source,
      const dns::Message& query,
      const SockAddr& to,
      const SockAddr& from)
  {
    if (not ShouldHookDNSMessage(query))
      co_return false;

    auto job = std::make_shared<dns::QueryJob>(std::move(source), query, to, from);
    auto& logicActor = m_Router->logicActor();
    logicActor.dispatch([this, job = std::move(job), q = query]() mutable {
      return DispatchHookedDNS(std::move(job), std::move(q));
    });
    co_return true;
  }

  runtime::Task<std::optional<dns::Message>>
  ExitEndpoint::HandleHookedDNSMessage(dns::Message msg)
  {
    std::weak_ptr<bool> alive{m_Alive};
    if (msg.questions[0].qtype == dns::qTypePTR)
    {
      auto maybe = dns::DecodePTR(msg.questions[0].qname);
      if (not maybe)
        co_return std::nullopt;
      auto ip = net::ToNet(*maybe);
      if (ip == m_IfAddr)
      {
        const RouterID us{GetRouter()->PublicKey()};
        msg.AddAReply(us.ToString(), 300);
      }
      else
      {
        auto itr = m_IPToKey.find(ip);
        if (itr != m_IPToKey.end() && m_SNodeKeys.find(itr->second) != m_SNodeKeys.end())
        {
          RouterID them = itr->second;
          msg.AddAReply(them.ToString());
        }
        else
          msg.AddNXReply();
      }
    }
    else if (msg.questions[0].qtype == dns::qTypeCNAME)
    {
      if (msg.questions[0].IsName("random.snode"))
      {
        if (auto random = co_await GetRouter()->GetRandomGoodRouter())
          msg.AddCNAMEReply(random->ToString(), 1);
        else
          msg.AddNXReply();
      }
      else if (msg.questions[0].IsName("localhost.loki"))
      {
        const RouterID us{m_Router->PublicKey()};
        msg.AddAReply(us.ToString(), 1);
      }
      else
        msg.AddNXReply();
    }
    else if (msg.questions[0].qtype == dns::qTypeA || msg.questions[0].qtype == dns::qTypeAAAA)
    {
      const bool isV6 = msg.questions[0].qtype == dns::qTypeAAAA;
      const bool isV4 = msg.questions[0].qtype == dns::qTypeA;
      if (msg.questions[0].IsName("random.snode"))
      {
        if (auto random = co_await GetRouter()->GetRandomGoodRouter())
        {
          msg.AddCNAMEReply(random->ToString(), 1);
          auto ip = ObtainServiceNodeIP(*random);
          msg.AddINReply(net::ToHost(ip), false);
        }
        else
          msg.AddNXReply();
        co_return msg;
      }
      if (msg.questions[0].IsName("localhost.loki"))
      {
        msg.AddINReply(net::ToHost(GetIfAddr()), isV6);
        co_return msg;
      }
      // forward dns for snode
      RouterID r;
      if (r.FromString(msg.questions[0].Name()))
      {
        net::ipv6addr_t ip;
        PubKey pubKey(r);
        if (isV4 && SupportsV6())
        {
          msg.hdr_fields |= dns::flags_QR | dns::flags_AA | dns::flags_RA;
        }
        else if (m_SNodeKeys.find(pubKey) == m_SNodeKeys.end())
        {
          // we do not have it mapped, async obtain it
          auto session = co_await ObtainSNodeSession(r);
          if (not alive.lock())
            co_return std::nullopt;
          if (session && session->IsReady())
          {
            msg.AddINReply(net::ToHost(m_KeyToIP[pubKey]), isV6);
          }
          else
          {
            msg.AddNXReply();
          }
          co_return msg;
        }
        else
        {
          // we have it mapped already as a service node
          auto itr = m_KeyToIP.find(pubKey);
          if (itr != m_KeyToIP.end())
          {
            ip = itr->second;
            msg.AddINReply(net::ToHost(ip), isV6);
          }
          else  // fallback case that should never happen (probably)
            msg.AddNXReply();
        }
      }
      else
        msg.AddNXReply();
    }
    co_return msg;
  }

  runtime::Task<std::shared_ptr<exit::BaseSession>>
  ExitEndpoint::ObtainSNodeSession(RouterID router)
  {
    std::weak_ptr<bool> alive{m_Alive};
    if (not m_Router->rcLookupHandler().SessionIsAllowed(router))
      co_return nullptr;

    auto ip = ObtainServiceNodeIP(router);
    auto itr = m_SNodeSessions.find(router);
    if (itr == m_SNodeSessions.end() || not itr->second)
    {
      class ExitSNodePacketSink final : public vpn::IPacketSink
      {
        ExitEndpoint* m_Endpoint;
        std::weak_ptr<bool> m_Alive;
        net::ipv6addr_t m_IP;

       public:
        ExitSNodePacketSink(ExitEndpoint* ep, std::weak_ptr<bool> alive, net::ipv6addr_t ip)
            : m_Endpoint{ep}, m_Alive{std::move(alive)}, m_IP{ip}
        {}

        runtime::Task<bool>
        WritePackets(std::span<const std::span<const byte_t>> packets) override
        {
          if (not m_Alive.lock())
            co_return false;
          bool ok = true;
          for (const auto& buf : packets)
          {
            if (not m_Endpoint->QueueSNodePacket(buf, m_IP))
              ok = false;
          }
          co_return ok;
        }
      };

      auto session = std::make_shared<exit::SNodeSession>(
          router,
          std::make_shared<ExitSNodePacketSink>(this, alive, ip),
          GetRouter(),
          2,
          1,
          true,
          this);
      itr = m_SNodeSessions.insert_or_assign(router, std::move(session)).first;
    }
    auto session = itr->second;
    auto ready = co_await session->WaitReady();
    if (not alive.lock())
      co_return nullptr;
    co_return ready;
  }

  llarp_time_t
  ExitEndpoint::Now() const
  {
    return m_Router->Now();
  }

  bool
  ExitEndpoint::VisitEndpointsFor(
      const PubKey& pk, std::function<bool(exit::Endpoint* const)> visit) const
  {
    for (auto [itr, end] = m_ActiveExits.equal_range(pk); itr != end; ++itr)
    {
      if (not visit(itr->second.get()))
        return true;
    }
    return false;
  }

  void
  ExitEndpoint::Flush()
  {
    while (not m_InetToNetwork.empty())
    {
      auto& top = m_InetToNetwork.top();

      // get a session by public key
      std::optional<PubKey> maybe_pk;
      {
        auto itr = m_IPToKey.find(top.dstv6());
        if (itr != m_IPToKey.end())
          maybe_pk = itr->second;
      }

      auto buf = const_cast<net::IPPacket&>(top).steal();
      m_InetToNetwork.pop();
      // we have no session for public key so drop
      if (not maybe_pk)
        continue;  // we are in a while loop

      const auto& pk = *maybe_pk;

      // check if this key is a service node
      if (m_SNodeKeys.count(pk))
      {
        // check if it's a service node session we made and queue it via our
        // snode session that we made otherwise use an inbound session that
        // was made by the other service node
        auto itr = m_SNodeSessions.find(pk);
        if (itr != m_SNodeSessions.end())
        {
          itr->second->SendPacketToRemote(std::move(buf), service::ProtocolType::TrafficV4);
          // we are in a while loop
          continue;
        }
      }
      auto tryFlushingTraffic = [this, buf = std::move(buf), pk](exit::Endpoint* const ep) -> bool {
        if (!ep->QueueInboundTraffic(buf, service::ProtocolType::TrafficV4))
        {
          log::warning(
              logcat,
              "{} dropped inbound traffic for session {} as we are overloaded (probably)",
              Name(),
              pk);
          // continue iteration
          return true;
        }
        // break iteration
        return false;
      };
      if (!VisitEndpointsFor(pk, tryFlushingTraffic))
      {
        // we may have all dead sessions, wtf now?
        log::warning(
            logcat,
            "{} dropped inbound traffic for session {} as we have no working endpoints",
            Name(),
            pk);
      }
    }

    for (auto& [pubkey, endpoint] : m_ActiveExits)
    {
      if (!endpoint->Flush())
      {
        log::warning(logcat, "exit session with {} dropped packets", pubkey);
      }
    }
    for (auto& [id, session] : m_SNodeSessions)
    {
      session->FlushUpstream();
      session->FlushDownstream();
    }
  }

  runtime::Task<void>
  ExitEndpoint::RunPacketLoop(
      EventLoop_ptr loop,
      runtime::AsyncGenerator<net::IPPacket> packets,
      runtime::Actor& logic,
      ExitEndpoint& self,
      std::weak_ptr<bool> alive)
  {
    while (auto pkt = co_await packets.next())
    {
      if (alive.expired())
        co_return;
      if (not co_await logic.schedule())
        co_return;
      if (alive.lock())
        self.OnInetPacket(std::move(*pkt));
      if (not loop->running())
        co_return;
      co_await loop->schedule();
    }
  }

  runtime::Task<void>
  ExitEndpoint::RunFlushLoop(
      EventLoop_ptr loop,
      std::shared_ptr<EventLoopTicker> t,
      runtime::Actor& logic,
      ExitEndpoint& self,
      std::weak_ptr<bool> alive)
  {
    while (t && co_await t->Wait())
    {
      if (alive.expired())
      {
        t->stop();
        co_return;
      }
      if (not co_await logic.schedule())
      {
        t->stop();
        co_return;
      }
      if (alive.lock())
        self.Flush();
      else
      {
        t->stop();
        co_return;
      }
      if (not loop->running())
      {
        t->stop();
        co_return;
      }
      co_await loop->schedule();
    }
  }

  bool
  ExitEndpoint::Start()
  {
    // map our address
    const PubKey us(m_Router->pubkey());
    const auto ip = GetIfAddr();
    m_KeyToIP[us] = ip;
    m_IPToKey[ip] = us;
    m_IPActivity[ip] = std::numeric_limits<llarp_time_t>::max();
    m_SNodeKeys.insert(us);

    vpn::InterfaceInfo info;
    info.ifname = m_ifname;
    info.addrs.emplace_back(m_OurRange);

    if (m_ShouldInitTun)
    {
      auto& logicActor = m_Router->logicActor();
      m_NetIf = GetRouter()->GetVPNPlatform()->CreateInterface(std::move(info), m_Router);
      m_Resolver = std::make_shared<dns::Server>(
          m_Router->loop(), logicActor, m_DNSConf, if_nametoindex(m_ifname.c_str()));
      m_Resolver->Start();
    }
    else
    {
      m_NetIf = GetRouter()->GetVPNPlatform()->CreateDummyInterface(std::move(info));
    }
    if (not m_NetIf)
    {
      log::error(logcat, "Could not create interface");
      return false;
    }
    auto loop = GetRouter()->loop();
    auto& logicActor = GetRouter()->logicActor();
    loop->spawn(RunPacketLoop(
        loop,
        loop->add_network_interface(m_NetIf),
        logicActor,
        *this,
        std::weak_ptr<bool>{m_Alive}));

    auto ticker = loop->make_ticker();
    loop->spawn(
        RunFlushLoop(loop, std::move(ticker), logicActor, *this, std::weak_ptr<bool>{m_Alive}));
    return true;
  }

  AbstractRouter*
  ExitEndpoint::GetRouter()
  {
    return m_Router;
  }

  net::ipv6addr_t
  ExitEndpoint::GetIfAddr() const
  {
    return m_IfAddr;
  }

  bool
  ExitEndpoint::Stop()
  {
    if (m_NetIf)
      m_NetIf->Stop();
    if (m_Resolver)
      m_Resolver->Stop();
    for (auto& item : m_SNodeSessions)
      item.second->Stop();
    return true;
  }

  bool
  ExitEndpoint::ShouldRemove() const
  {
    for (auto& item : m_SNodeSessions)
      if (!item.second->ShouldRemove())
        return false;
    return true;
  }

  bool
  ExitEndpoint::HasLocalMappedAddrFor(const PubKey& pk) const
  {
    return m_KeyToIP.find(pk) != m_KeyToIP.end();
  }

  net::ipv6addr_t
  ExitEndpoint::GetIPForIdent(const PubKey pk)
  {
    net::ipv6addr_t found{};
    if (!HasLocalMappedAddrFor(pk))
    {
      // allocate and map
      found = AllocateNewAddress();
      if (!m_KeyToIP.emplace(pk, found).second)
      {
        log::error(logcat, "{} failed to map {} to {}", Name(), pk, found);
        return found;
      }
      if (!m_IPToKey.emplace(found, pk).second)
      {
        log::error(logcat, "{} failed to map {} to {}", Name(), found, pk);
        return found;
      }
      if (HasLocalMappedAddrFor(pk))
        log::info(logcat, "{} mapping {} to {}", Name(), pk, found);
      else
        log::error(logcat, "{} failed to map {} to {}", Name(), pk, found);
    }
    else
      found = m_KeyToIP[pk];

    MarkIPActive(found);
    m_KeyToIP.rehash(0);
    assert(HasLocalMappedAddrFor(pk));
    return found;
  }

  net::ipv6addr_t
  ExitEndpoint::AllocateNewAddress()
  {
    if (m_NextAddr < net::ToHost(m_HigestAddr))
      return net::ToNet(++m_NextAddr);

    // find oldest activity ip address
    net::ipv6addr_t found = {0};
    llarp_time_t min = std::numeric_limits<llarp_time_t>::max();
    for (const auto& [addr, time] : m_IPActivity)
    {
      if (time < min)
      {
        found = addr;
        min = time;
      }
    }
    // kick old ident off exit
    // TODO: DoS
    PubKey pk = m_IPToKey[found];
    KickIdentOffExit(pk);

    return found;
  }

  EndpointBase::AddressVariant_t
  ExitEndpoint::LocalAddress() const
  {
    return RouterID{m_Router->pubkey()};
  }

  void
  ExitEndpoint::SRVRecordsChanged()
  {
    m_Router->ModifyOurRC(
        [srvRecords = SRVRecords()](RouterContact rc) -> std::optional<RouterContact> {
          // check if there are any new srv records
          bool shouldUpdate = false;

          for (const auto& rcSrv : rc.srvRecords)
          {
            if (srvRecords.count(rcSrv) == 0)
              shouldUpdate = true;
          }

          // no new records so don't modify
          if (not shouldUpdate)
            return std::nullopt;

          // we got new entries so we clear the whole vector on the rc and recreate it
          rc.srvRecords.clear();
          for (auto& record : srvRecords)
            rc.srvRecords.emplace_back(record);
          // set the verssion to 1 because we have srv records
          rc.version = 1;
          return rc;
        });
  }

  std::optional<EndpointBase::SendStat>
  ExitEndpoint::GetStatFor(AddressVariant_t) const
  {
    /// TODO: implement me
    return std::nullopt;
  }

  std::unordered_set<EndpointBase::AddressVariant_t>
  ExitEndpoint::AllRemoteEndpoints() const
  {
    std::unordered_set<AddressVariant_t> remote;
    for (const auto& [path, pubkey] : m_Paths)
    {
      remote.emplace(RouterID{pubkey.data()});
    }
    return remote;
  }

  namespace
  {
    bool
    PolicyMatches(const exit::Policy& policy, const net::IPPacket& pkt)
    {
      if (policy.proto != 0 and policy.proto != pkt.protocol())
        return false;
      if (policy.port == 0)
        return true;
      const auto port = pkt.DstPort();
      return port and net::ToHost(*port).h == policy.port;
    }

    bool
    PoliciesAllow(
        const net::IPPacket& pkt,
        const std::vector<exit::Policy>& blacklist,
        const std::vector<exit::Policy>& whitelist)
    {
      for (const auto& policy : blacklist)
      {
        if (PolicyMatches(policy, pkt))
          return false;
      }
      if (whitelist.empty())
        return true;
      for (const auto& policy : whitelist)
      {
        if (PolicyMatches(policy, pkt))
          return true;
      }
      return false;
    }
  }  // namespace

  bool
  ExitEndpoint::QueueOutboundTraffic(net::IPPacket pkt)
  {
    if (pkt.empty())
      return false;

    net::ipv6addr_t dst{};
    if (pkt.IsV6())
      dst = pkt.dstv6();
    else if (pkt.IsV4())
      dst = pkt.dst4to6();
    else
      return false;

    if (m_Router->Net().IsBogonIP(dst) and not m_OurRange.Contains(dst))
    {
      log::warning(logcat, "{} dropping exit packet to bogon destination", Name());
      return false;
    }
    if (m_LocalTrafficPolicy and not m_LocalTrafficPolicy->AllowsTraffic(pkt))
      return false;

    PubKey pk{};
    if (auto itr = m_IPToKey.find(pkt.srcv6()); itr != m_IPToKey.end())
      pk = itr->second;
    else if (pkt.IsV4())
    {
      if (auto v4 = m_IPToKey.find(pkt.src4to6()); v4 != m_IPToKey.end())
        pk = v4->second;
    }
    const auto* blacklist = m_ExitBlacklist.contains(pk) ? &m_ExitBlacklist[pk] : nullptr;
    const auto* whitelist = m_ExitWhitelist.contains(pk) ? &m_ExitWhitelist[pk] : nullptr;
    static const std::vector<exit::Policy> empty;
    if (not PoliciesAllow(pkt, blacklist ? *blacklist : empty, whitelist ? *whitelist : empty))
    {
      log::debug(logcat, "{} dropping exit packet blocked by client policy", Name());
      return false;
    }

    return m_NetIf && m_NetIf->WritePacket(std::move(pkt));
  }

  void
  ExitEndpoint::KickIdentOffExit(const PubKey& pk)
  {
    log::info(logcat, "{} kicking {} off exit", Name(), pk);
    net::ipv6addr_t ip = m_KeyToIP[pk];
    m_KeyToIP.erase(pk);
    m_IPToKey.erase(ip);
    m_ExitBlacklist.erase(pk);
    m_ExitWhitelist.erase(pk);
    for (auto [exit_itr, end] = m_ActiveExits.equal_range(pk); exit_itr != end;)
      exit_itr = m_ActiveExits.erase(exit_itr);
  }

  void
  ExitEndpoint::MarkIPActive(net::ipv6addr_t ip)
  {
    m_IPActivity[ip] = GetRouter()->Now();
  }

  void
  ExitEndpoint::OnInetPacket(net::IPPacket pkt)
  {
    m_InetToNetwork.emplace(std::move(pkt));
  }

  bool
  ExitEndpoint::QueueSNodePacket(std::span<const byte_t> buf, net::ipv6addr_t from)
  {
    net::IPPacket pkt{buf};
    if (pkt.empty())
      return false;
    net::ipv6addr_t dst{};
    if (pkt.IsV6())
      dst = pkt.dstv6();
    else if (pkt.IsV4())
      dst = pkt.dst4to6();
    else
      return false;
    if (m_Router->Net().IsBogonIP(dst) and not m_OurRange.Contains(dst))
      return false;
    // rewrite ip
    if (m_UseV6)
      pkt.UpdateIPv6Address(from, m_IfAddr);
    else
      pkt.UpdateIPv4Address(net::TruncateV6(from), net::TruncateV6(m_IfAddr));
    return m_NetIf and m_NetIf->WritePacket(std::move(pkt));
  }

  exit::Endpoint*
  ExitEndpoint::FindEndpointByPath(const PathID_t& path)
  {
    exit::Endpoint* endpoint = nullptr;
    PubKey pk;
    if (auto itr = m_Paths.find(path); itr != m_Paths.end())
      pk = itr->second;
    else
      return nullptr;
    for (auto [itr, end] = m_ActiveExits.equal_range(pk); itr != end; ++itr)
    {
      if (itr->second->PubKey() != pk)
        continue;
      if (auto current = itr->second->GetCurrentPath(); current and current->RXID() == path)
      {
        endpoint = itr->second.get();
        break;
      }
    }
    return endpoint;
  }

  bool
  ExitEndpoint::UpdateEndpointPath(const PubKey& remote, const PathID_t& next)
  {
    // check if already mapped
    if (auto itr = m_Paths.find(next); itr != m_Paths.end())
      return false;
    m_Paths.emplace(next, remote);
    return true;
  }

  void
  ExitEndpoint::Configure(const NetworkConfig& networkConfig, const DnsConfig& dnsConfig)
  {
    /*
     * TODO: pre-config refactor, this was checking a couple things that were extremely vague
     *       these could have appeared on either [dns] or [network], but they weren't documented
     *       anywhere
     *
    if (k == "type" && v == "null")
    {
      m_ShouldInitTun = false;
      return true;
    }
    if (k == "exit")
    {
      m_PermitExit = IsTrueValue(v.c_str());
      return true;
    }
     */

    m_DNSConf = dnsConfig;
    m_PermitExit = networkConfig.m_AllowExit;
    m_LocalTrafficPolicy = networkConfig.m_TrafficPolicy;

    if (networkConfig.m_endpointType == "null")
    {
      m_ShouldInitTun = false;
      m_OurRange = IPRange::FromIPv4(10, 0, 0, 1, 8);
    }
    else
    {
      m_OurRange = networkConfig.m_ifaddr;
      if (!m_OurRange.addr.n)
      {
        const auto maybe = m_Router->Net().FindFreeRange();
        if (not maybe.has_value())
          throw std::runtime_error("cannot find free interface range");
        m_OurRange = *maybe;
      }
    }
    const auto host_str = m_OurRange.BaseAddressString();
    // string, or just a plain char array?
    m_IfAddr = m_OurRange.addr;
    m_NextAddr = net::ToHost(m_IfAddr);
    m_HigestAddr = m_OurRange.HighestAddr();
    m_UseV6 = not m_OurRange.IsV4();

    if (m_ShouldInitTun)
    {
      m_ifname = networkConfig.m_ifname;
      if (m_ifname.empty())
      {
        const auto maybe = m_Router->Net().FindFreeTun();
        if (not maybe.has_value())
          throw std::runtime_error("cannot find free interface name");
        m_ifname = *maybe;
      }
      log::info(logcat, "{} set ifname to {}", Name(), m_ifname);
    }
  }

  net::ipv6addr_t
  ExitEndpoint::ObtainServiceNodeIP(const RouterID& other)
  {
    const PubKey pubKey{other};
    const PubKey us{m_Router->pubkey()};
    // just in case
    if (pubKey == us)
      return m_IfAddr;

    auto ip = GetIPForIdent(pubKey);
    if (m_SNodeKeys.emplace(pubKey).second)
    {
      class ExitSNodePacketSink final : public vpn::IPacketSink
      {
        ExitEndpoint* m_Endpoint;
        std::weak_ptr<bool> m_Alive;
        net::ipv6addr_t m_IP;

       public:
        ExitSNodePacketSink(ExitEndpoint* ep, std::weak_ptr<bool> alive, net::ipv6addr_t ip)
            : m_Endpoint{ep}, m_Alive{std::move(alive)}, m_IP{ip}
        {}

        runtime::Task<bool>
        WritePackets(std::span<const std::span<const byte_t>> packets) override
        {
          if (not m_Alive.lock())
            co_return false;
          bool ok = true;
          for (const auto& buf : packets)
          {
            if (not m_Endpoint->QueueSNodePacket(buf, m_IP))
              ok = false;
          }
          co_return ok;
        }
      };

      auto session = std::make_shared<exit::SNodeSession>(
          other,
          std::make_shared<ExitSNodePacketSink>(this, std::weak_ptr<bool>{m_Alive}, ip),
          GetRouter(),
          2,
          1,
          true,
          this);
      // this is a new service node make an outbound session to them
      m_SNodeSessions[other] = session;
    }
    return ip;
  }

  bool
  ExitEndpoint::AllocateNewExit(
      const PubKey pk,
      const PathID_t& path,
      bool wantInternet,
      std::vector<exit::Policy> blacklist,
      std::vector<exit::Policy> whitelist)
  {
    if (wantInternet && !m_PermitExit)
      return false;
    path::HopHandler_ptr handler =
        m_Router->pathContext().GetByUpstream(m_Router->PublicKey(), path);
    if (handler == nullptr)
      return false;
    auto ip = GetIPForIdent(pk);
    if (GetRouter()->pathContext().TransitHopPreviousIsRouter(path, pk))
    {
      // we think this path belongs to a service node
      // mark it as such so we don't make an outbound session to them
      m_SNodeKeys.emplace(pk);
    }
    m_ActiveExits.emplace(
        pk, std::make_unique<exit::Endpoint>(pk, handler, !wantInternet, ip, this));

    m_Paths[path] = pk;
    m_ExitBlacklist[pk] = std::move(blacklist);
    m_ExitWhitelist[pk] = std::move(whitelist);

    return HasLocalMappedAddrFor(pk);
  }

  std::string
  ExitEndpoint::Name() const
  {
    return m_Name;
  }

  void
  ExitEndpoint::DelEndpointInfo(const PathID_t& path)
  {
    m_Paths.erase(path);
  }

  void
  ExitEndpoint::RemoveExit(const exit::Endpoint* ep)
  {
    for (auto [itr, end] = m_ActiveExits.equal_range(ep->PubKey()); itr != end; ++itr)
    {
      if (itr->second->GetCurrentPath() == ep->GetCurrentPath())
      {
        m_ActiveExits.erase(itr);
        // now ep is gone af
        return;
      }
    }
  }

  runtime::Task<void>
  ExitEndpoint::Tick(llarp_time_t now)
  {
    {
      std::vector<std::shared_ptr<exit::SNodeSession>> toTick;
      auto itr = m_SNodeSessions.begin();
      while (itr != m_SNodeSessions.end())
      {
        if (itr->second->IsExpired(now))
          itr = m_SNodeSessions.erase(itr);
        else
        {
          toTick.push_back(itr->second);
          ++itr;
        }
      }
      for (auto& session : toTick)
        co_await session->Tick(now);
    }
    {
      // expire
      auto itr = m_ActiveExits.begin();
      while (itr != m_ActiveExits.end())
      {
        if (itr->second->IsExpired(now))
          itr = m_ActiveExits.erase(itr);
        else
          ++itr;
      }
      // pick chosen exits and tick
      m_ChosenExits.clear();
      itr = m_ActiveExits.begin();
      while (itr != m_ActiveExits.end())
      {
        // do we have an exit set for this key?
        if (m_ChosenExits.find(itr->first) != m_ChosenExits.end())
        {
          // yes
          if (m_ChosenExits[itr->first]->createdAt < itr->second->createdAt)
          {
            // if the iterators's exit is newer use it for the chosen exit for
            // key
            if (!itr->second->LooksDead(now))
              m_ChosenExits[itr->first] = itr->second.get();
          }
        }
        else if (!itr->second->LooksDead(now))  // set chosen exit if not dead for key that
                                                // doesn't have one yet
          m_ChosenExits[itr->first] = itr->second.get();
        // tick which clears the tx rx counters
        itr->second->Tick(now);
        ++itr;
      }
    }
  }

  int
  ExitEndpoint::Rank() const
  {
    return 0;
  }

  std::string_view
  ExitEndpoint::ResolverName() const
  {
    return "snode";
  }

  void
  ExitEndpoint::MarkAddressOutbound(AddressVariant_t)
  {}
}  // namespace llarp::handlers
