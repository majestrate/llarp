#include <llarp/util/alloc.h>
#include <llarp/config/config.hpp>
#include <llarp/exit/session.hpp>
#include <llarp/service/endpoint.hpp>
#include <llarp/service/endpoint_state.hpp>
#include <llarp/service/endpoint_util.hpp>
#include <llarp/service/hidden_service_address_lookup.hpp>
#include <llarp/service/auth.hpp>
#include <llarp/service/outbound_context.hpp>
#include <llarp/service/protocol.hpp>
#include <llarp/service/info.hpp>
#include <llarp/service/protocol_type.hpp>

#include <llarp/net/ip.hpp>
#include <llarp/net/ip_packet.hpp>
#include <llarp/net/ip_range.hpp>
#include <llarp/messages/relay.hpp>
#include <llarp/dht/context.hpp>
#include <llarp/dht/key.hpp>
#include <llarp/dht/messages/findintro.hpp>
#include <llarp/dht/messages/findname.hpp>
#include <llarp/dht/messages/findrouter.hpp>
#include <llarp/dht/messages/gotintro.hpp>
#include <llarp/dht/messages/gotname.hpp>
#include <llarp/dht/messages/gotrouter.hpp>
#include <llarp/dht/messages/pubintro.hpp>
#include <llarp/nodedb.hpp>
#include <llarp/profiling.hpp>
#include <llarp/router/abstractrouter.hpp>
#include <llarp/router/route_poker.hpp>
#include <llarp/routing/dht_message.hpp>
#include <llarp/routing/path_transfer_message.hpp>
#include <llarp/path/pathset.hpp>
#include <llarp/util/fair_queue.hpp>
#include <llarp/util/logging.hpp>
#include <llarp/util/str.hpp>
#include <llarp/util/buffer.hpp>
#include <llarp/link/link_manager.hpp>
#include <llarp/util/priority_queue.hpp>

#include <memory>
#include <optional>
#include <type_traits>
#include <utility>
#include <variant>
#include <algorithm>

namespace llarp::service
{
  static auto logcat = log::Cat("endpoint");

  Endpoint::Endpoint(AbstractRouter* r, Context* parent)
      : path::Builder{r, 3, path::default_len, m_Actor}
      , context{parent}
      , m_InboundTrafficQueue{2048}
      , m_SendQueue{2048}
      , m_RecvQueue{2048}
      , m_IntrosetLookupFilter{5s}
  {
    m_state = std::make_unique<EndpointState>();
    m_state->m_Router = r;
    m_state->m_Name = "endpoint";
    m_RecvQueue.enable();
  }

  std::weak_ptr<bool>
  Endpoint::AliveToken() const
  {
    return m_Alive;
  }

  bool
  Endpoint::HasIfAddr() const
  {
    return false;
  }

  net::ipv6addr_t
  Endpoint::GetIfAddr() const
  {
    return {0};
  }

  std::optional<net::TrafficPolicy>
  Endpoint::GetExitPolicy() const
  {
    return std::nullopt;
  }

  std::set<IPRange>
  Endpoint::GetOwnedRanges() const
  {
    return {};
  }

  vpn::EgresPacketRouter*
  Endpoint::EgresPacketRouter()
  {
    return nullptr;
  }

  vpn::NetworkInterface*
  Endpoint::GetVPNInterface()
  {
    return nullptr;
  }

  const Identity&
  Endpoint::GetIdentity() const
  {
    return m_Identity;
  }

  bool
  Endpoint::ShouldBundleRC() const
  {
    return false;
  }

  llarp_time_t
  Endpoint::PathAlignmentTimeout() const
  {
    constexpr auto DefaultPathAlignmentTimeout = 30s;
    return DefaultPathAlignmentTimeout;
  }

  bool
  Endpoint::SetupNetworking()
  {
    // XXX: override me
    return true;
  }

  bool
  Endpoint::IsolationFailed()
  {
    // XXX: override me
    return false;
  }

  runtime::Actor&
  Endpoint::actor()
  {
    return m_Actor;
  }

  runtime::Actor*
  Endpoint::owningActor()
  {
    return &m_Actor;
  }

  void
  Endpoint::TriggerRecvFlush()
  {
    if (not m_RecvFlushScheduled.exchange(true, std::memory_order_acq_rel))
    {
      m_Actor.dispatch([weak = GetWeak(), self = this]() -> runtime::Task<void> {
        auto keepalive = weak.lock();
        if (not keepalive)
          co_return;
        if (not co_await self->m_Actor.defer())
          co_return;
        self->m_RecvFlushScheduled.store(false, std::memory_order_release);
        self->FlushRecvData();
      });
    }
  }

  void
  Endpoint::TriggerTrafficFlush()
  {
    if (not m_TrafficFlushScheduled.exchange(true, std::memory_order_acq_rel))
    {
      m_Actor.dispatch([weak = GetWeak(), self = this]() -> runtime::Task<void> {
        auto keepalive = weak.lock();
        if (not keepalive)
          co_return;
        if (not co_await self->m_Actor.defer())
          co_return;
        self->m_TrafficFlushScheduled.store(false, std::memory_order_release);
        self->FlushPendingTraffic();
      });
    }
  }

  void
  Endpoint::TriggerPump()
  {
    TriggerPumpFlush();
  }

  void
  Endpoint::TriggerPumpFlush()
  {
    if (not m_Actor.running())
      return;
    m_PumpFlushDirty.store(true, std::memory_order_seq_cst);
    if (not m_PumpFlushScheduled.exchange(true, std::memory_order_seq_cst))
    {
      m_Actor.dispatch([weak = GetWeak(), self = this]() -> runtime::Task<void> {
        auto keepalive = weak.lock();
        if (not keepalive)
          co_return;
        if (not co_await self->m_Actor.defer())
        {
          self->m_PumpFlushScheduled.store(false, std::memory_order_seq_cst);
          co_return;
        }
        while (self->m_PumpFlushDirty.exchange(false, std::memory_order_seq_cst))
        {
          co_await self->Pump(self->Router()->Now());
          if (not co_await self->m_Actor.schedule())
            break;
        }
        self->m_PumpFlushScheduled.store(false, std::memory_order_seq_cst);
        if (self->m_PumpFlushDirty.load(std::memory_order_seq_cst) and self->m_Actor.running())
          self->TriggerPumpFlush();
      });
    }
  }

  bool
  Endpoint::Configure(const NetworkConfig& conf, [[maybe_unused]] const DnsConfig& dnsConf)
  {
    if (conf.m_Paths.has_value())
      numDesiredPaths = *conf.m_Paths;

    if (conf.m_Hops.has_value())
      numHops = *conf.m_Hops;

    conf.m_ExitMap.ForEachEntry(
        [&](const IPRange& range, const service::Address& addr) { MapExitRange(range, addr); });

    for (auto [exit, auth] : conf.m_ExitAuths)
    {
      SetAuthInfoForEndpoint(exit, auth);
    }

    conf.m_LNSExitMap.ForEachEntry([&](const IPRange& range, const std::string& name) {
      std::optional<AuthInfo> auth;
      const auto itr = conf.m_LNSExitAuths.find(name);
      if (itr != conf.m_LNSExitAuths.end())
        auth = itr->second;
      m_StartupLNSMappings[name] = std::make_pair(range, auth);
    });

    return m_state->Configure(conf);
  }

  bool
  Endpoint::HasPendingPathToService(const Address& addr) const
  {
    return m_state->m_PendingServiceLookups.find(addr) != m_state->m_PendingServiceLookups.end();
  }

  void
  Endpoint::RegenAndPublishIntroSet()
  {
    const auto now = llarp::time_now_ms();
    m_LastIntrosetRegenAttempt = now;
    std::set<Introduction, CompareIntroTimestamp> intros;
    if (const auto maybe =
            GetCurrentIntroductionsWithFilter([now](const service::Introduction& intro) -> bool {
              return not intro.ExpiresSoon(now, path::intro_stale_threshold);
            }))
    {
      intros.insert(maybe->begin(), maybe->end());
    }
    else
    {
      log::warning(
          logcat,
          "could not publish descriptors for endpoint {} because we couldn't get enough valid "
          "introductions",
          Name());
      m_Actor.dispatch([weak = GetWeak(), self = this]() -> runtime::Task<void> {
        if (auto k = weak.lock())
          co_await self->BuildOne(self->GetRoles());
      });
      return;
    }

    introSet().supportedProtocols.clear();

    // add supported ethertypes
    if (HasIfAddr())
    {
      if (IPRange::V4MappedRange().Contains(GetIfAddr()))
      {
        introSet().supportedProtocols.push_back(ProtocolType::TrafficV4);
      }
      else
      {
        introSet().supportedProtocols.push_back(ProtocolType::TrafficV6);
      }

      // exit related stuffo
      if (m_state->m_ExitEnabled)
      {
        introSet().supportedProtocols.push_back(ProtocolType::Exit);
        introSet().exitTrafficPolicy = GetExitPolicy();
        introSet().ownedRanges = GetOwnedRanges();
      }
    }

    introSet().intros.clear();
    for (auto& intro : intros)
    {
      if (introSet().intros.size() < numDesiredPaths)
        introSet().intros.emplace_back(std::move(intro));
    }
    if (introSet().intros.empty())
    {
      log::warning(logcat, "not enough intros to publish introset for {}", Name());
      if (ShouldBuildMore(now))
      {
        m_Actor.dispatch([weak = GetWeak(), self = this]() -> runtime::Task<void> {
          if (auto k = weak.lock())
            co_await self->ManualRebuild(1, self->GetRoles());
        });
      }
      return;
    }
    auto maybe = m_Identity.EncryptAndSignIntroSet(introSet(), now);
    if (not maybe)
    {
      log::warning(logcat, "failed to generate introset for endpoint {}", Name());
      return;
    }
    if (PublishIntroSet(*maybe, Router()))
    {
      log::info(logcat, "(re)publishing introset for endpoint {}", Name());
    }
    else
    {
      log::warning(logcat, "failed to publish intro set for endpoint {}", Name());
    }
  }

  bool
  Endpoint::IsReady() const
  {
    const auto now = Now();
    if (introSet().intros.empty())
      return false;
    if (introSet().IsExpired(now))
      return false;
    return true;
  }

  bool
  Endpoint::HasPendingRouterLookup(const RouterID remote) const
  {
    const auto& routers = m_state->m_PendingRouters;
    return routers.find(remote) != routers.end();
  }

  std::optional<std::variant<Address, RouterID>>
  Endpoint::GetEndpointWithConvoTag(ConvoTag tag) const
  {
    auto itr = Sessions().find(tag);
    if (itr != Sessions().end())
    {
      return itr->second.remote.Addr();
    }

    for (const auto& item : m_state->m_SNodeSessions)
    {
      if (const auto maybe = item.second->CurrentPath())
      {
        if (ConvoTag{maybe->as_array()} == tag)
          return item.first;
      }
    }
    return std::nullopt;
  }

  runtime::Task<std::pair<bool, std::string>>
  Endpoint::map_exit(std::string name, std::string token, std::vector<IPRange> ranges)
  {
    auto self = GetSelf();
    co_await m_Actor.schedule();

    if (ranges.empty())
      co_return {false, "no ranges provided"};

    auto maybe_addr = co_await LookupNameAsync(name);
    co_await m_Actor.schedule();

    if (not maybe_addr)
      co_return {false, fmt::format("exit not found: {}", name)};

    if (auto* addr_ptr = std::get_if<Address>(&*maybe_addr))
    {
      Address addr{*addr_ptr};

      SetAuthInfoForEndpoint(addr, AuthInfo{token});
      MarkAddressOutbound(addr);
      auto* ctx = co_await EnsurePathToService(addr, PathAlignmentTimeout());
      co_await m_Actor.schedule();

      if (ctx == nullptr)
        co_return {false, fmt::format("could not establish flow to {}", name)};

      auto result = co_await ctx->AsyncSendAuth();
      co_await m_Actor.schedule();

      if (result.code != AuthResultCode::eAuthAccepted)
        co_return {false, std::move(result.reason)};

      for (const auto& range : ranges)
        MapExitRange(range, addr);

      if (auto poker = m_router->routePoker())
        co_await poker->Up();
      co_return {true, std::move(result.reason)};
    }

    co_return {false, "exit via snode not supported"};
  }

  runtime::Task<std::vector<dns::SRVData>>
  Endpoint::LookupServiceAsync(std::string name, std::string service)
  {
    auto self = GetSelf();
    co_await m_Actor.schedule();

    auto maybe_addr = co_await LookupNameAsync(name);
    co_await m_Actor.schedule();
    if (not maybe_addr)
      co_return {};

    auto maybe_tag = co_await EnsurePathTo(*maybe_addr, PathAlignmentTimeout());
    co_await m_Actor.schedule();
    if (not maybe_tag)
      co_return {};

    if (auto* addr = std::get_if<Address>(&*maybe_addr))
    {
      const auto& container = m_state->m_RemoteSessions;
      if (auto itr = container.find(*addr); itr != container.end())
        co_return itr->second->GetCurrentIntroSet().GetMatchingSRVRecords(service);
      co_return {};
    }
    if (auto* router_id = std::get_if<RouterID>(&*maybe_addr))
    {
      if (auto maybe_rc = co_await Router()->nodedb()->Get(*router_id))
        co_return maybe_rc->srvRecords;
      co_return {};
    }
    co_return {};
  }

  bool
  Endpoint::IntrosetIsStale() const
  {
    return introSet().HasExpiredIntros(Now());
  }

  runtime::Task<void>
  Endpoint::ResolveStartupLNSMapping(
      std::string name, std::pair<std::optional<IPRange>, std::optional<AuthInfo>> info)
  {
    auto self = GetSelf();
    auto maybe_addr = co_await LookupNameAsync(name);
    co_await m_Actor.schedule();
    if (maybe_addr.has_value())
    {
      const auto& maybe_range = info.first;
      const auto& maybe_auth = info.second;

      m_StartupLNSMappings.erase(name);
      if (auto* addr = std::get_if<service::Address>(&*maybe_addr))
      {
        if (maybe_range.has_value())
          m_ExitMap.Insert(*maybe_range, *addr);
        if (maybe_auth.has_value())
          SetAuthInfoForEndpoint(*addr, *maybe_auth);
      }
    }
  }

  runtime::Task<void>
  Endpoint::Tick(llarp_time_t)
  {
    auto self = GetSelf();
    if (not co_await m_Actor.schedule())
      co_return;
    const auto now = Now();
    co_await path::Builder::Tick(now);
    // publish descriptors
    if (ShouldPublishDescriptors(now))
    {
      RegenAndPublishIntroSet();
    }
    // decay introset lookup filter
    m_IntrosetLookupFilter.Decay(now);
    // expire name cache
    m_state->nameCache.Decay(now);
    // expire snode sessions
    co_await EndpointUtil::ExpireSNodeSessions(now, m_state->m_SNodeSessions);
    // expire pending tx
    EndpointUtil::ExpirePendingTx(now, m_state->m_PendingLookups);
    // expire pending router lookups
    EndpointUtil::ExpirePendingRouterLookups(now, m_state->m_PendingRouters);

    // deregister dead sessions
    EndpointUtil::DeregisterDeadSessions(now, m_state->m_DeadSessions);
    // tick remote sessions
    co_await EndpointUtil::TickRemoteSessions(
        now, m_state->m_RemoteSessions, m_state->m_DeadSessions, Sessions());
    // expire convotags
    EndpointUtil::ExpireConvoSessions(now, Sessions());
    m_OrderedRecv.PruneKeys([this](const ConvoTag& t) { return Sessions().contains(t); });
    m_OrderedAckSend.PruneKeys([this](const ConvoTag& t) { return Sessions().contains(t); });
    m_OrderedSend.PruneKeys([this](const ConvoTag& t) { return Sessions().contains(t); });
    std::erase_if(
        m_InFlightAckBatches, [this](const auto& kv) { return not Sessions().contains(kv.first); });
    std::erase_if(m_InFlightSendBatches, [this](const auto& kv) {
      return not Sessions().contains(kv.first);
    });
    if (m_OrderedRecv.HasStalledGap())
      FlushOrderedRecv();
    if (m_OrderedAckSend.HasStalledGap() or m_OrderedSend.HasStalledGap())
      FlushOrderedSend();
    if (m_PendingTrafficDrops != m_LastLoggedPendingTrafficDrops)
    {
      m_LastLoggedPendingTrafficDrops = m_PendingTrafficDrops;
      log::info(logcat, "[EP_STATS] name={} pending_drops={}", Name(), m_PendingTrafficDrops);
    }

    if (NumInStatus(path::ePathEstablished, path::ePathRoleIntro) > 1)
    {
      for (const auto& item : m_StartupLNSMappings)
      {
        m_Actor.dispatch(
            [weak = GetWeak(), this, name = item.first, info = item.second]()
                -> runtime::Task<void> {
              auto keepalive = weak.lock();
              if (not keepalive)
                co_return;
              co_await ResolveStartupLNSMapping(name, info);
            });
      }
    }
    if (m_Overhead.ShouldReport())
    {
      m_Overhead.Report(Name());
      m_Overhead.Clear();
    }
  }

  void
  OverheadStats::Report(std::string_view name) const
  {
    log::debug(logcat, "Overhead for {}: {:.2f}% ({} / {})", name, percent(), overhead, total);
    last_report = llarp::time_now_ms();
  }

  bool
  OverheadStats::ShouldReport() const
  {
    constexpr auto ReportInterval = 1s;
    return last_report + ReportInterval <= llarp::time_now_ms();
  }

  bool
  Endpoint::StopLocal()
  {
    // stop remote sessions
    log::debug(logcat, "Endpoint stopping remote sessions.");
    EndpointUtil::StopRemoteSessions(m_state->m_RemoteSessions);
    // stop snode sessions
    log::debug(logcat, "Endpoint stopping snode sessions.");
    EndpointUtil::StopSnodeSessions(m_state->m_SNodeSessions);
    // cancel any pending lookup waiters so suspended coroutines do not leak
    auto pendingServiceLookups = std::exchange(m_state->m_PendingServiceLookups, {});
    for (auto& [addr, w] : pendingServiceLookups)
    {
      w->ctx = nullptr;
      if (auto h = std::exchange(w->handle, {}))
        h.resume();
    }
    auto pendingRouters = std::exchange(m_state->m_PendingRouters, {});
    for (auto& [rid, job] : pendingRouters)
    {
      job.nodedb.reset();
      job.InformResult({});
    }
    m_state->lnsTracker.CancelAll();
    m_state->m_PendingLookups.clear();
    log::debug(logcat, "Endpoint stopping its path builder.");
    return path::Builder::Stop();
  }

  bool
  Endpoint::Stop()
  {
    if (m_Actor.on_actor())
      return StopLocal();
    if (not m_Actor.running())
      return m_Actor.started() ? false : StopLocal();

    struct StopState
    {
      std::atomic<bool> done{false};
      std::atomic<bool> ok{false};

      void
      complete(bool result) noexcept
      {
        ok.store(result, std::memory_order_release);
        done.store(true, std::memory_order_release);
        done.notify_all();
      }
    };
    struct StopSignal
    {
      std::shared_ptr<StopState> state;

      explicit StopSignal(std::shared_ptr<StopState> s) : state{std::move(s)}
      {}
      StopSignal(const StopSignal&) = delete;
      StopSignal&
      operator=(const StopSignal&) = delete;
      StopSignal(StopSignal&& other) noexcept : state{std::exchange(other.state, nullptr)}
      {}
      StopSignal&
      operator=(StopSignal&& other) noexcept
      {
        if (this != &other)
        {
          finish(false);
          state = std::exchange(other.state, nullptr);
        }
        return *this;
      }

      void
      finish(bool result) noexcept
      {
        if (auto s = std::exchange(state, nullptr))
          s->complete(result);
      }

      ~StopSignal() noexcept
      {
        finish(false);
      }
    };

    auto state = std::make_shared<StopState>();
    m_Actor.dispatch([this, sig = StopSignal{state}]() mutable { sig.finish(StopLocal()); });
    state->done.wait(false, std::memory_order_acquire);
    m_Actor.stop();
    return state->ok.load(std::memory_order_acquire);
  }

  uint64_t
  Endpoint::GenTXID()
  {
    uint64_t txid = randint();
    const auto& lookups = m_state->m_PendingLookups;
    while (lookups.find(txid) != lookups.end())
      ++txid;
    return txid;
  }

  std::string
  Endpoint::Name() const
  {
    return m_state->m_Name + ":" + m_Identity.pub.Name();
  }

  void
  Endpoint::PutLookup(IServiceLookup* lookup, uint64_t txid)
  {
    m_state->m_PendingLookups.emplace(txid, std::unique_ptr<IServiceLookup>(lookup));
  }

  bool
  Endpoint::HandleGotIntroMessage(dht::GotIntroMessage_constptr msg)
  {
    if (not m_Actor.on_actor())
    {
      m_Actor.dispatch([weak = GetWeak(), self = this, m = std::move(msg)] {
        if (auto keepalive = weak.lock())
          self->HandleGotIntroMessage(m);
      });
      return true;
    }
    std::set<EncryptedIntroSet> remote;
    for (const auto& introset : msg->found)
    {
      if (not introset.Verify(Now()))
      {
        log::error(logcat, "{} got invalid introset", Name());
        return false;
      }
      remote.insert(introset);
    }
    auto& lookups = m_state->m_PendingLookups;
    auto itr = lookups.find(msg->txid);
    if (itr == lookups.end())
    {
      log::warning(
          logcat,
          "invalid lookup response for hidden service endpoint {} txid={}",
          Name(),
          msg->txid);
      return true;
    }
    std::unique_ptr<IServiceLookup> lookup = std::move(itr->second);
    lookups.erase(itr);
    lookup->HandleIntrosetResponse(remote);
    return true;
  }

  bool
  Endpoint::HasInboundConvo(const Address& addr) const
  {
    for (const auto& item : Sessions())
    {
      if (item.second.remote.Addr() == addr and item.second.inbound)
        return true;
    }
    return false;
  }

  bool
  Endpoint::HasOutboundConvo(const Address& addr) const
  {
    for (const auto& item : Sessions())
    {
      if (item.second.remote.Addr() == addr && not item.second.inbound)
        return true;
    }
    return false;
  }

  bool
  Endpoint::BeginIntroAuth(const ConvoTag& tag)
  {
    if (tag.IsZero() or HasConvoTag(tag))
      return false;
    return m_InFlightIntroTags.insert(tag).second;
  }

  void
  Endpoint::EndIntroAuth(const ConvoTag& tag)
  {
    m_InFlightIntroTags.erase(tag);
  }

  bool
  Endpoint::InsertSessionIfAbsent(
      const ConvoTag& tag,
      const ServiceInfo& info,
      bool inbound,
      const Introduction& replyIntro,
      const SharedSecret& sharedKey)
  {
    if (tag.IsZero() or info.Addr().IsZero())
    {
      log::error(logcat, "{} cannot insert invalid session {} T={}", Name(), info, tag);
      return false;
    }
    Session session{};
    session.remote = info;
    session.inbound = inbound;
    session.replyIntro = replyIntro;
    session.sharedKey = sharedKey;
    return Sessions().try_emplace(tag, std::move(session)).second;
  }

  void
  Endpoint::NotifyVerifiedInboundTraffic(const ConvoTag& tag, const Address& remote)
  {
    auto [first, last] = m_state->m_RemoteSessions.equal_range(remote);
    for (auto itr = first; itr != last; ++itr)
    {
      if (itr->second and itr->second->currentConvoTag == tag)
      {
        itr->second->MarkInboundTrafficVerified(Now());
        break;
      }
    }
  }

  void
  Endpoint::PutSenderFor(const ConvoTag& tag, const ServiceInfo& info, bool inbound)
  {
    if (info.Addr().IsZero())
    {
      log::error(logcat, "{} cannot put invalid service info {} T={}", Name(), info, tag);
      return;
    }
    auto itr = Sessions().find(tag);
    if (itr == Sessions().end())
    {
      itr = Sessions().emplace(tag, Session{}).first;
      itr->second.inbound = inbound;
      itr->second.remote = info;
    }
  }

  size_t
  Endpoint::RemoveAllConvoTagsFor(service::Address remote)
  {
    size_t removed = 0;
    auto& sessions = Sessions();
    auto itr = sessions.begin();
    while (itr != sessions.end())
    {
      if (itr->second.remote.Addr() == remote)
      {
        itr = sessions.erase(itr);
        removed++;
      }
      else
        ++itr;
    }
    return removed;
  }

  bool
  Endpoint::GetSenderFor(const ConvoTag& tag, ServiceInfo& si) const
  {
    auto itr = Sessions().find(tag);
    if (itr == Sessions().end())
      return false;
    si = itr->second.remote;
    si.UpdateAddr();
    return true;
  }

  void
  Endpoint::PutIntroFor(const ConvoTag& tag, const Introduction& intro)
  {
    auto& s = Sessions()[tag];
    s.intro = intro;
  }

  bool
  Endpoint::GetIntroFor(const ConvoTag& tag, Introduction& intro) const
  {
    auto itr = Sessions().find(tag);
    if (itr == Sessions().end())
      return false;
    intro = itr->second.intro;
    return true;
  }

  void
  Endpoint::PutReplyIntroFor(const ConvoTag& tag, const Introduction& intro)
  {
    auto itr = Sessions().find(tag);
    if (itr == Sessions().end())
    {
      return;
    }
    itr->second.replyIntro = intro;
  }

  bool
  Endpoint::GetReplyIntroFor(const ConvoTag& tag, Introduction& intro) const
  {
    auto itr = Sessions().find(tag);
    if (itr == Sessions().end())
      return false;
    intro = itr->second.replyIntro;
    return true;
  }

  bool
  Endpoint::GetConvoTagsForService(const Address& addr, std::set<ConvoTag>& tags) const
  {
    return EndpointUtil::GetConvoTagsForService(Sessions(), addr, tags);
  }

  bool
  Endpoint::GetCachedSessionKeyFor(const ConvoTag& tag, SharedSecret& secret) const
  {
    auto itr = Sessions().find(tag);
    if (itr == Sessions().end())
      return false;
    secret = itr->second.sharedKey;
    return true;
  }

  void
  Endpoint::PutCachedSessionKeyFor(const ConvoTag& tag, const SharedSecret& k)
  {
    auto itr = Sessions().find(tag);
    if (itr == Sessions().end())
    {
      itr = Sessions().emplace(tag, Session{}).first;
    }
    itr->second.sharedKey = k;
  }

  void
  Endpoint::ConvoTagTX(const ConvoTag& tag)
  {
    if (Sessions().count(tag))
      Sessions()[tag].TX();
  }

  void
  Endpoint::ConvoTagRX(const ConvoTag& tag)
  {
    if (Sessions().count(tag))
      Sessions()[tag].RX();
  }

  bool
  Endpoint::LoadKeyFile()
  {
    const auto& keyfile = m_state->m_Keyfile;
    if (!keyfile.empty())
    {
      m_Identity.EnsureKeys(keyfile, Router()->keyManager()->needBackup());
    }
    else
    {
      m_Identity.RegenerateKeys();
    }
    return true;
  }

  bool
  Endpoint::Start()
  {
    m_Actor.start("llarp-endpoint");
    // how can I tell if a m_Identity isn't loaded?
    if (!m_DataHandler)
    {
      m_DataHandler = this;
    }
    return true;
  }

  // Keep this here (rather than the header) so that we don't need to include endpoint_state.hpp
  // in endpoint.hpp for the unique_ptr member destructor.
  Endpoint::~Endpoint()
  {
    m_Alive.reset();
    if (m_state)
    {
      auto pendingServiceLookups = std::exchange(m_state->m_PendingServiceLookups, {});
      for (auto& [addr, w] : pendingServiceLookups)
      {
        w->ctx = nullptr;
        if (auto h = std::exchange(w->handle, {}))
          h.resume();
      }
      auto pendingRouters = std::exchange(m_state->m_PendingRouters, {});
      for (auto& [rid, job] : pendingRouters)
      {
        job.nodedb.reset();
        job.InformResult({});
      }
      m_state->lnsTracker.CancelAll();
      m_state->m_PendingLookups.clear();
    }
  }

  bool
  Endpoint::PublishIntroSet(const EncryptedIntroSet& introset, AbstractRouter* r)
  {
    const auto paths = GetManyPathsWithUniqueEndpoints(
        this,
        llarp::dht::IntroSetRelayRedundancy,
        dht::Key_t{introset.derivedSigningKey.as_array()});

    if (paths.size() != llarp::dht::IntroSetRelayRedundancy)
    {
      log::warning(
          logcat,
          "Cannot publish intro set because we only have {} paths, but need {}",
          paths.size(),
          llarp::dht::IntroSetRelayRedundancy);
      return false;
    }

    // do publishing for each path selected
    size_t published = 0;

    for (const auto& path : paths)
    {
      for (size_t i = 0; i < llarp::dht::IntroSetRequestsPerRelay; ++i)
      {
        if (PublishIntroSetVia(introset, r, path, published))
          published++;
      }
    }
    if (published != llarp::dht::IntroSetStorageRedundancy)
      log::warning(
          logcat,
          "Publish introset failed: could only publish {} copies but wanted {}",
          published,
          llarp::dht::IntroSetStorageRedundancy);
    return published == llarp::dht::IntroSetStorageRedundancy;
  }

  struct PublishIntroSetJob : public IServiceLookup
  {
    EncryptedIntroSet m_IntroSet;
    uint64_t m_relayOrder;
    PublishIntroSetJob(
        Endpoint* parent,
        uint64_t id,
        EncryptedIntroSet introset,
        uint64_t relayOrder,
        llarp_time_t timeout)
        : IServiceLookup(parent, parent->actor(), id, "PublishIntroSet", timeout)
        , m_IntroSet(std::move(introset))
        , m_relayOrder(relayOrder)
    {}

    std::shared_ptr<routing::IMessage>
    BuildRequestMessage() override
    {
      auto msg = std::make_shared<routing::DHTMessage>();
      msg->M.emplace_back(
          std::make_unique<dht::PublishIntroMessage>(m_IntroSet, txid, true, m_relayOrder));
      return msg;
    }

    runtime::Task<bool>
    Run(path::Path_ptr path, AbstractRouter* r)
    {
      auto wait = WaitForResponse();
      if (not co_await SendRequestViaPath(std::move(path), r))
        co_return false;
      auto resp = co_await std::move(wait);
      co_return not std::get<std::set<EncryptedIntroSet>>(resp).empty();
    }
  };

  void
  Endpoint::IntroSetPublishFail()
  {
    auto now = Now();
    if (ShouldPublishDescriptors(now))
    {
      RegenAndPublishIntroSet();
    }
    else if (NumInStatus(path::ePathEstablished, path::ePathRoleIntro) < 3)
    {
      if (introSet().HasExpiredIntros(now))
      {
        m_Actor.dispatch([weak = GetWeak(), self = this]() -> runtime::Task<void> {
          if (auto k = weak.lock())
            co_await self->ManualRebuild(1, self->GetRoles());
        });
      }
    }
  }

  size_t
  Endpoint::UniqueEndpoints() const
  {
    return m_state->m_RemoteSessions.size() + m_state->m_SNodeSessions.size();
  }

  constexpr auto PublishIntrosetTimeout = 20s;

  bool
  Endpoint::PublishIntroSetVia(
      const EncryptedIntroSet& introset,
      AbstractRouter* r,
      path::Path_ptr path,
      uint64_t relayOrder)
  {
    auto* job =
        new PublishIntroSetJob(this, GenTXID(), introset, relayOrder, PublishIntrosetTimeout);
    log::info(logcat, "Publish Introset for {} via endpoint {}", Name(), path->Endpoint());
    m_state->m_LastPublishAttempt = Now();
    m_Actor.dispatch(
        [weak_self = GetWeak(),
         self = this,
         lookup = job,
         p = std::move(path),
         router = r]() mutable -> runtime::Task<void> {
          const bool ok = co_await lookup->Run(std::move(p), router);
          auto keepalive = weak_self.lock();
          if (not keepalive)
            co_return;
          if (ok)
            self->IntroSetPublished();
          else
            self->IntroSetPublishFail();
        });
    return true;
  }

  void
  Endpoint::ResetInternalState()
  {
    path::Builder::ResetInternalState();
    static auto resetState = [](auto& container, auto getter) {
      for (auto& item : container)
        getter(item)->ResetInternalState();
    };
    resetState(m_state->m_RemoteSessions, [](const auto& item) { return item.second; });
    resetState(m_state->m_SNodeSessions, [](const auto& item) { return item.second; });
  }

  bool
  Endpoint::ShouldPublishDescriptors(llarp_time_t now) const
  {
    if (not m_PublishIntroSet)
      return false;

    // wait for all pending builds to settle before republishing introset.
    if (NumInStatus(path::ePathBuilding, path::ePathRoleIntro) > 0)
      return false;

    const auto& lastEventAt = m_state->m_LastPublishAttempt;
    const auto next_pub = lastEventAt
        + (m_state->m_IntroSet.HasStaleIntros(now, path::intro_stale_threshold)
               ? IntrosetPublishRetryCooldown
               : 60s);

    return now >= next_pub;
  }

  void
  Endpoint::IntroSetPublished()
  {
    const auto now = Now();
    // We usually get 4 confirmations back (one for each DHT location), which
    // is noisy: suppress this log message if we already had a confirmation in
    // the last second.
    if (m_state->m_LastPublish < now - 1s)
      log::info(logcat, "{} IntroSet publish confirmed", Name());
    else
      log::debug(logcat, "{} Additional IntroSet publish confirmed", Name());

    m_state->m_LastPublish = now;
  }

  runtime::Task<std::optional<std::vector<RouterContact>>>
  Endpoint::GetHopsForBuild()
  {
    if (not co_await m_Actor.schedule())
      co_return std::nullopt;
    std::unordered_set<RouterID> exclude;
    ForEachPath([&exclude](auto path) { exclude.insert(path->Endpoint()); });
    auto blacklist = SnodeBlacklist();
    const auto maybe = co_await m_router->nodedb()->GetRandom(
        [exclude, r = m_router](const auto& rc) -> runtime::Task<bool> {
          if (exclude.count(rc.pubkey) != 0)
            co_return false;
          if (co_await r->routerProfiling().IsBadForPath(rc.pubkey))
            co_return false;
          co_return not co_await r->IsInvalidRelay(rc.pubkey);
        });

    if (maybe)
    {
      if (auto hops = co_await path::Builder::GetHopsAlignedToForBuild(maybe->pubkey, blacklist))
        co_return hops;
    }
    // fallback for small number of nodes.
    co_return co_await path::Builder::GetHopsForBuild();
  }

  runtime::Task<std::optional<std::vector<RouterContact>>>
  Endpoint::GetHopsForBuildWithEndpoint(RouterID endpoint)
  {
    co_return co_await path::Builder::GetHopsAlignedToForBuild(endpoint, SnodeBlacklist());
  }

  void
  Endpoint::PathBuildStarted(path::Path_ptr path)
  {
    path::Builder::PathBuildStarted(path);
  }

  constexpr auto MaxOutboundContextPerRemote = 1;

  void
  Endpoint::PutNewOutboundContext(const service::IntroSet& introset, llarp_time_t left)
  {
    const Address addr{introset.addressKeys.Addr()};

    auto& remoteSessions = m_state->m_RemoteSessions;

    if (remoteSessions.count(addr) < MaxOutboundContextPerRemote)
    {
      remoteSessions.emplace(addr, std::make_shared<OutboundContext>(introset, this));
      log::info(logcat, "Created New outbound context for {}", addr.ToString());
    }

    auto sessionRange = remoteSessions.equal_range(addr);
    for (auto itr = sessionRange.first; itr != sessionRange.second; ++itr)
    {
      m_Actor.dispatch(
          [weak_self = GetWeak(),
           self = this,
           ctx = itr->second,
           target = addr,
           timeout = std::max(left, PathAlignmentTimeout())]() -> runtime::Task<void> {
            auto* session = co_await ctx->WaitUntilReady(timeout);
            // only publish success here; a timeout must not fail TUN waiters while
            // handshake can still complete. Pump/death notify those waiters.
            if (session)
            {
              if (auto keepalive = weak_self.lock())
                self->InformPathToService(target, session);
            }
          });
    }
  }

  runtime::Task<void>
  Endpoint::HandleVerifyGotRouter(dht::GotRouterMessage_constptr msg, RouterID id, bool valid)
  {
    auto self = GetSelf();
    if (not co_await m_Actor.schedule())
      co_return;
    auto& pendingRouters = m_state->m_PendingRouters;
    auto itr = pendingRouters.find(id);
    if (itr != pendingRouters.end())
    {
      auto job = std::move(itr->second);
      pendingRouters.erase(itr);
      if (valid)
        job.InformResult(msg->foundRCs);
      else
        job.InformResult({});
    }
  }

  runtime::Task<void>
  Endpoint::VerifyGotRouterAsync(RouterContact rc, dht::GotRouterMessage_constptr msg)
  {
    auto weak = GetWeak();
    co_await Router()->ScheduleWork();
    const bool valid = rc.Verify(llarp::time_now_ms());
    if (auto self = weak.lock())
    {
      if (valid)
        co_await Router()->nodedb()->PutIfNewer(rc);
      co_await HandleVerifyGotRouter(std::move(msg), rc.pubkey, valid);
    }
  }

  bool
  Endpoint::HandleGotRouterMessage(dht::GotRouterMessage_constptr msg)
  {
    if (not msg->foundRCs.empty())
    {
      for (auto& rc : msg->foundRCs)
      {
        m_Actor.dispatch([weak = GetWeak(), this, rc, msg]() -> runtime::Task<void> {
          auto keepalive = weak.lock();
          if (not keepalive)
            co_return;
          co_await VerifyGotRouterAsync(rc, msg);
        });
      }
    }
    else
    {
      auto& routers = m_state->m_PendingRouters;
      std::vector<RouterLookupJob> matched;
      for (auto itr = routers.begin(); itr != routers.end();)
      {
        if (itr->second.txid == msg->txid)
        {
          matched.push_back(std::move(itr->second));
          itr = routers.erase(itr);
        }
        else
          ++itr;
      }
      for (auto& job : matched)
        job.InformResult({});
    }
    return true;
  }

  struct LookupNameJob : public IServiceLookup
  {
    ShortHash namehash;

    LookupNameJob(Endpoint* parent, uint64_t id, std::string lnsName)
        : IServiceLookup(parent, parent->actor(), id, std::move(lnsName))
    {
      CryptoManager::instance()->shorthash(
          namehash,
          std::span<const byte_t>{reinterpret_cast<const byte_t*>(name.data()), name.size()});
    }

    std::shared_ptr<routing::IMessage>
    BuildRequestMessage() override
    {
      auto msg = std::make_shared<routing::DHTMessage>();
      static_assert(dht::Key_t::SIZE == sizeof(namehash));
      msg->M.emplace_back(
          std::make_unique<dht::FindNameMessage>(dht::Key_t{}, dht::Key_t{namehash.data()}, txid));
      return msg;
    }

    runtime::Task<std::optional<Address>>
    Run(path::Path_ptr path, AbstractRouter* r)
    {
      auto wait = WaitForResponse();
      if (not co_await SendRequestViaPath(std::move(path), r))
        co_return std::nullopt;
      auto resp = co_await std::move(wait);
      co_return std::get<std::optional<Address>>(resp);
    }

   protected:
    LookupResponse_t
    TimeoutResponse() const override
    {
      return std::optional<Address>{std::nullopt};
    }
  };

  bool
  Endpoint::HasExit() const
  {
    for (const auto& [name, info] : m_StartupLNSMappings)
    {
      if (info.first.has_value())
        return true;
    }

    return not m_ExitMap.Empty();
  }

  path::Path::UniqueEndpointSet_t
  Endpoint::GetUniqueEndpointsForLookup() const
  {
    path::Path::UniqueEndpointSet_t paths;
    ForEachPath([&paths](auto path) {
      if (path and path->IsReady() and path->SupportsAllRoles(path::ePathRoleIntro))
        paths.insert(path);
    });
    return paths;
  }

  bool
  Endpoint::ReadyForNetwork() const
  {
    return IsReady() and ReadyToDoLookup(GetUniqueEndpointsForLookup().size());
  }

  bool
  Endpoint::ReadyToDoLookup(size_t num_paths) const
  {
    // Currently just checks the number of paths, but could do more checks in the future.
    return num_paths >= MIN_ENDPOINTS_FOR_LNS_LOOKUP;
  }

  runtime::Task<std::optional<std::variant<Address, RouterID>>>
  Endpoint::LookupNameAsync(std::string name)
  {
    auto self = GetSelf();
    co_await m_Actor.schedule();

    if (not NameIsValid(name))
      co_return ParseAddress(name);

    auto& cache = m_state->nameCache;
    if (const auto maybe = cache.Get(name); maybe.has_value())
      co_return maybe;

    log::info(logcat, "{} looking up LNS name: {}", Name(), name);
    auto paths = GetUniqueEndpointsForLookup();
    // not enough paths
    if (not ReadyToDoLookup(paths.size()))
    {
      log::warning(
          logcat,
          "{} not enough paths for lns lookup, have {} need {}",
          Name(),
          paths.size(),
          MIN_ENDPOINTS_FOR_LNS_LOOKUP);
      co_return std::nullopt;
    }

    constexpr size_t max_lns_lookup_endpoints = 7;
    // pick up to max_unique_lns_endpoints random paths to do lookups from
    std::vector<path::Path_ptr> chosenpaths;
    chosenpaths.insert(chosenpaths.begin(), paths.begin(), paths.end());
    std::shuffle(chosenpaths.begin(), chosenpaths.end(), CSRNG{});
    chosenpaths.resize(std::min(paths.size(), max_lns_lookup_endpoints));

    struct LNSAwaiter
    {
      Endpoint* ep;
      std::string name;
      std::vector<path::Path_ptr> paths;
      NameLookupWaiter waiter{};

      bool
      await_ready() const noexcept
      {
        return false;
      }

      void
      await_suspend(std::coroutine_handle<> h)
      {
        waiter.handle = h;
        if (ep->m_state->lnsTracker.RegisterWaiter(name, paths.size(), &waiter))
        {
          for (const auto& path : paths)
          {
            log::info(logcat, "{} lookup {} from {}", ep->Name(), name, path->Endpoint());
            auto* job = new LookupNameJob{ep, ep->GenTXID(), name};
            ep->m_Actor.dispatch(
                [weak_self = ep->GetWeak(),
                 endpoint = ep,
                 lookup = job,
                 p = path,
                 lns_name = name]() mutable -> runtime::Task<void> {
                  auto found = co_await lookup->Run(std::move(p), endpoint->m_router);
                  auto keepalive = weak_self.lock();
                  if (not keepalive)
                    co_return;
                  endpoint->m_state->lnsTracker.ReportResult(lns_name, found);
                });
          }
        }
      }

      std::optional<AddressVariant_t>
      await_resume() noexcept
      {
        return std::move(waiter.result);
      }
    };

    auto result = co_await LNSAwaiter{this, name, std::move(chosenpaths)};
    co_await m_Actor.schedule();

    if (result)
    {
      var::visit(
          [&result, &cache, &name](auto&& value) {
            if (value.IsZero())
            {
              cache.Remove(name);
              result = std::nullopt;
            }
          },
          *result);
    }
    if (result)
      cache.Put(name, *result);

    co_return result;
  }

  bool
  Endpoint::HandleGotNameMessage(std::shared_ptr<const dht::GotNameMessage> msg)
  {
    auto& lookups = m_state->m_PendingLookups;
    auto itr = lookups.find(msg->TxID);
    if (itr == lookups.end())
      return false;

    // decrypt entry
    const auto maybe = msg->result.Decrypt(itr->second->name);
    // extract and erase before informing result so resumed coroutines see clean state
    auto lookup = std::move(itr->second);
    lookups.erase(itr);
    lookup->HandleNameResponse(maybe);
    return true;
  }

  void
  Endpoint::EnsureRouterIsKnown(const RouterID& router)
  {
    if (not router.IsValidIdentity())
      return;
    if (not m_KnownRoutersFilter.Insert(router))
      return;
    auto db = Router()->nodedb();
    auto& dbActor = db->actor();
    dbActor.dispatch([weak = GetWeak(), self = this, db, router]() -> runtime::Task<void> {
      auto keepalive = weak.lock();
      if (not keepalive)
        co_return;
      if (not co_await db->Has(router))
        (void)co_await self->LookupRouterAnon(router);
    });
  }

  runtime::Task<std::optional<std::vector<RouterContact>>>
  Endpoint::LookupRouterAnon(RouterID router)
  {
    using llarp::dht::FindRouterMessage;
    auto self = GetSelf();
    co_await m_Actor.schedule();

    if (not router.IsValidIdentity())
      co_return std::nullopt;

    auto& routers = m_state->m_PendingRouters;
    if (routers.find(router) != routers.end())
      co_return std::nullopt;

    auto path = GetEstablishedPathClosestTo(router);
    if (not path)
      co_return std::nullopt;

    routing::DHTMessage msg;
    const auto txid = GenTXID();
    msg.M.emplace_back(std::make_unique<FindRouterMessage>(txid, router));
    auto& pathActor = path->owningActor();
    co_await pathActor.schedule();
    msg.S = path->NextSeqNo();
    const bool sent = co_await path->SendRoutingMessage(msg, Router());
    co_await m_Actor.schedule();
    if (not sent)
      co_return std::nullopt;
    if (m_state->m_PendingRouters.find(router) != m_state->m_PendingRouters.end())
      co_return std::nullopt;

    struct RouterLookupAwaiter
    {
      Endpoint* ep;
      RouterID router;
      uint64_t txid;
      RouterLookupWaiter waiter{};

      bool
      await_ready() const noexcept
      {
        return false;
      }

      void
      await_suspend(std::coroutine_handle<> h)
      {
        waiter.handle = h;
        ep->m_state->m_PendingRouters.emplace(
            router,
            RouterLookupJob{
                txid,
                ep->Now(),
                router,
                ep->m_router->nodedb(),
                &ep->m_router->logicActor(),
                &waiter});
      }

      std::optional<std::vector<RouterContact>>
      await_resume() noexcept
      {
        return std::move(waiter.results);
      }
    };

    co_return co_await RouterLookupAwaiter{.ep = this, .router = router, .txid = txid};
  }

  void
  Endpoint::HandlePathBuilt(path::Path_ptr p)
  {
    path::Builder::HandlePathBuilt(p);
  }

  runtime::Task<bool>
  Endpoint::HandlePathHiddenServiceFrame(path::Path_ptr p, service::ProtocolFrame&& msg)
  {
    m_Actor.dispatch([self = GetSelf(), this, p = std::move(p), m = std::move(msg)]() mutable {
      return HandleHiddenServiceFrame(std::move(p), std::move(m));
    });
    return runtime::make_ready_task(true);
  }

  bool
  Endpoint::TryFastHiddenServiceFrame(path::Path_ptr p, service::ProtocolFrame& frame)
  {
    if (frame.R or frame.T.IsZero())
      return false;

    SharedSecret shared{};
    ServiceInfo si{};
    if (not GetCachedSessionKeyFor(frame.T, shared) or shared.IsZero()
        or not GetSenderFor(frame.T, si) or si.Addr().IsZero())
    {
      if (not HasConvoTag(frame.T))
        SendResetConvoTag(frame.T, std::move(p), frame.F);
      return true;
    }

    auto ticket = AllocateRecvTicket(frame.T);
    ProtocolFrame::SpawnFastDecrypt(
        Loop(),
        std::move(p),
        std::move(frame),
        std::move(shared),
        std::move(si),
        this,
        std::move(ticket));
    return true;
  }

  bool
  Endpoint::HandlePathHiddenServiceFrameFast(path::Path_ptr p, service::ProtocolFrame&& msg)
  {
    if (not m_Actor.on_actor())
      return false;
    if (TryFastHiddenServiceFrame(p, msg))
      return true;
    m_Actor.dispatch([self = GetSelf(), this, p = std::move(p), m = std::move(msg)]() mutable {
      return HandleHiddenServiceFrame(std::move(p), std::move(m));
    });
    return true;
  }

  thread::KeyedTicket
  Endpoint::AllocateRecvTicket(const ConvoTag& tag)
  {
    return m_OrderedRecv.AllocateTicket(tag);
  }

  void
  Endpoint::EnqueueOrderedRecv(
      const ConvoTag& tag,
      thread::KeyedTicket ticket,
      path::Path_ptr fromPath,
      PathID_t pathid,
      std::vector<std::shared_ptr<ProtocolMessage>> msgs)
  {
    m_OrderedRecv.Complete(
        tag,
        std::move(ticket),
        OrderedRecvBatch{
            .fromPath = std::move(fromPath), .pathid = pathid, .msgs = std::move(msgs)},
        [this]() { TriggerOrderedRecvFlush(); });
  }

  void
  Endpoint::TriggerOrderedRecvFlush()
  {
    if (not m_Actor.running())
    {
      m_OrderedRecv.CancelScheduledFlush();
      return;
    }
    m_Actor.dispatch([weak = GetWeak(), self = this]() -> runtime::Task<void> {
      auto keepalive = weak.lock();
      if (not keepalive)
        co_return;
      self->FlushOrderedRecv();
    });
  }

  void
  Endpoint::FlushOrderedRecv()
  {
    const auto deadline = m_OrderedRecv.Drain([this](OrderedRecvBatch&& batch) {
      if (not batch.fromPath)
        return;
      for (auto& msg_ptr : batch.msgs)
      {
        if (not msg_ptr)
          continue;
        if (not HandleDataMessage(batch.fromPath, batch.pathid, std::move(msg_ptr)))
          log::warning(logcat, "failed to handle data message from {}", batch.fromPath->Name());
      }
    });
    if (deadline and not m_OrderedRecvRetryArmed and m_Actor.running())
    {
      if (auto loop = Loop())
      {
        const auto now = decltype(m_OrderedRecv)::Clock::now();
        const auto delay =
            *deadline > now ? std::chrono::duration_cast<llarp_time_t>(*deadline - now) + 1ms : 1ms;
        m_OrderedRecvRetryArmed = true;
        loop->spawn(RetryOrderedRecvAfter(delay));
      }
    }
  }

  runtime::Task<void>
  Endpoint::RetryOrderedRecvAfter(llarp_time_t delay)
  {
    auto keepalive = GetSelf();
    if (auto loop = Loop())
      co_await loop->sleep(delay, m_Actor);
    if (not m_Actor.running() or not co_await m_Actor.schedule())
      co_return;
    m_OrderedRecvRetryArmed = false;
    FlushOrderedRecv();
  }

  bool
  Endpoint::HandlePathDataDrop(path::Path_ptr p, const PathID_t& dst, uint64_t seq)
  {
    log::warning(
        logcat, "{} message {} dropped by endpoint {} via {}", Name(), seq, p->Endpoint(), dst);
    return true;
  }

  std::unordered_map<std::string, std::string>
  Endpoint::NotifyParams() const
  {
    return {{"LOKINET_ADDR", m_Identity.pub.Addr().ToString()}};
  }

  void
  Endpoint::FlushRecvData()
  {
    while (auto maybe = m_RecvQueue.tryPopFront())
    {
      auto& ev = *maybe;
      if (not ev.msg)
        continue;
      if (not ev.fromPath)
        continue;
      ProtocolMessage::ProcessAsync(ev.fromPath, ev.pathid, ev.msg);
    }
  }

  void
  Endpoint::QueueRecvData(RecvDataEvent ev)
  {
    m_RecvQueue.tryPushBack(std::move(ev));
    TriggerRecvFlush();
  }

  bool
  Endpoint::HandleDataMessage(
      path::Path_ptr p, const PathID_t from, std::shared_ptr<ProtocolMessage> msg)
  {
    auto itr = Sessions().find(msg->tag);
    if (itr == Sessions().end())
    {
      log::warning(logcat, "dropping message for unknown session T={}", msg->tag);
      return false;
    }
    const auto& sessionSender = itr->second.remote;
    if (sessionSender.Addr().IsZero() or msg->sender != sessionSender)
    {
      log::warning(logcat, "dropping message whose sender does not match session T={}", msg->tag);
      return false;
    }
    Introduction intro = msg->introReply;
    if (itr->second.inbound and p)
    {
      intro.pathID = from;
      intro.router = p->Endpoint();
    }
    else if (not itr->second.inbound)
    {
      NotifyVerifiedInboundTraffic(msg->tag, msg->sender.Addr());
    }
    itr->second.replyIntro = intro;
    itr->second.RX();
    return ProcessDataMessage(std::move(msg));
  }

  bool
  Endpoint::HasPathToSNode(const RouterID ident) const
  {
    auto range = m_state->m_SNodeSessions.equal_range(ident);
    auto itr = range.first;
    while (itr != range.second)
    {
      if (itr->second->IsReady())
      {
        return true;
      }
      ++itr;
    }
    return false;
  }

  EndpointBase::AddressVariant_t
  Endpoint::LocalAddress() const
  {
    return m_Identity.pub.Addr();
  }

  std::optional<EndpointBase::SendStat>
  Endpoint::GetStatFor(AddressVariant_t) const
  {
    // TODO: implement me
    return std::nullopt;
  }

  std::unordered_set<EndpointBase::AddressVariant_t>
  Endpoint::AllRemoteEndpoints() const
  {
    std::unordered_set<AddressVariant_t> remote;
    for (const auto& item : Sessions())
    {
      remote.insert(item.second.remote.Addr());
    }
    for (const auto& item : m_state->m_SNodeSessions)
    {
      remote.insert(item.first);
    }
    return remote;
  }

  bool
  Endpoint::HandleInboundPacket(
      const ConvoTag tag, std::vector<byte_t>&& pkt, ProtocolType t, uint64_t seqno)
  {
    return HandleInboundPacket(tag, std::span<const byte_t>{pkt}, t, seqno);
  }

  bool
  Endpoint::ProcessDataMessage(std::shared_ptr<ProtocolMessage> msg)
  {
    if ((msg->proto == ProtocolType::Exit
         && (m_state->m_ExitEnabled || m_ExitMap.ContainsValue(msg->sender.Addr())))
        || msg->proto == ProtocolType::TrafficV4 || msg->proto == ProtocolType::TrafficV6)
    {
      if (IsTunnelECNMarked(msg->tunnel_flags))
      {
        // 1-bit tunnel egress ECN decapsulation: mark ECN-capable inner IP packets CE and drop
        // Not-ECT inner packets so non-ECN flows still get loss-based congestion backoff.
        net::IPPacket ip{std::move(msg->payload)};
        if (not ip.ApplyTunnelECN(true))
          return true;
        msg->payload = ip.steal();
        msg->tunnel_flags = 0;
      }
      if (m_Actor.on_actor() and m_InboundTrafficQueue.empty())
      {
        if (HandleInboundPacket(msg->tag, std::move(msg->payload), msg->proto, msg->seqno))
          ConvoTagRX(msg->tag);
        else
          log::warning(logcat, "Failed to handle inbound message");
        return true;
      }
      m_InboundTrafficQueue.tryPushBack(std::move(msg));
      TriggerPumpFlush();
      return true;
    }
    if (msg->proto == ProtocolType::Control)
    {
      // TODO: implement me (?)
      // right now it's just random noise
      return true;
    }
    return false;
  }

  runtime::Task<std::optional<AuthResult>>
  Endpoint::AsyncProcessAuthMessage(std::shared_ptr<ProtocolMessage> msg)
  {
    if (m_AuthPolicy)
    {
      if (m_AuthPolicy->AsyncAuthPending(msg->tag))
        co_return std::nullopt;
      // do 1 authentication attempt and drop everything else
      co_return co_await m_AuthPolicy->AuthenticateAsync(std::move(msg));
    }
    co_await Router()->loop()->schedule();
    co_return AuthResult{AuthResultCode::eAuthAccepted, "OK"};
  }

  void
  Endpoint::SendAuthResult(path::Path_ptr path, PathID_t replyPath, ConvoTag tag, AuthResult result)
  {
    // not applicable because we are not an exit or don't have an endpoint auth policy
    if ((not m_state->m_ExitEnabled) or m_AuthPolicy == nullptr)
      return;
    ProtocolFrame f{};
    f.R = AuthResultCodeAsInt(result.code);
    f.T = tag;
    f.F = path->intro.pathID;
    Randomize(f.N);
    if (result.code == AuthResultCode::eAuthAccepted)
    {
      ProtocolMessage msg;

      std::vector<byte_t> reason{};
      reason.resize(result.reason.size());
      std::ranges::copy(result.reason, reason.data());
      msg.PutBuffer(reason);
      if (m_AuthPolicy)
        msg.proto = ProtocolType::Auth;
      else
        msg.proto = ProtocolType::Control;

      if (not GetReplyIntroFor(tag, msg.introReply))
      {
        log::error(logcat, "Failed to send auth reply: no reply intro");
        return;
      }
      msg.sender = m_Identity.pub;
      SharedSecret sessionKey{};
      if (not GetCachedSessionKeyFor(tag, sessionKey))
      {
        log::error(logcat, "failed to send auth reply: no cached session key");
        return;
      }
      if (not f.EncryptAndSign(msg, sessionKey, m_Identity))
      {
        log::error(logcat, "Failed to encrypt and sign auth reply");
        return;
      }
    }
    else
    {
      if (not f.Sign(m_Identity))
      {
        log::error(logcat, "failed to sign auth reply result");
        return;
      }
    }
    m_SendQueue.tryPushBack(
        SendEvent_t{std::make_shared<routing::PathTransferMessage>(f, replyPath), std::move(path)});
  }

  void
  Endpoint::RemoveConvoTag(const ConvoTag& t)
  {
    Sessions().erase(t);
    m_OrderedRecv.EraseKey(t);
    m_OrderedAckSend.EraseKey(t);
    m_OrderedSend.EraseKey(t);
    m_InFlightAckBatches.erase(t);
    m_InFlightSendBatches.erase(t);
  }

  void
  Endpoint::SendResetConvoTag(ConvoTag tag, path::Path_ptr p, PathID_t from)
  {
    if (not p or tag.IsZero() or from.IsZero())
      return;
    ProtocolFrame f{};
    f.R = 1;
    f.T = tag;
    f.F = p->intro.pathID;
    if (not f.Sign(m_Identity))
    {
      log::error(logcat, "failed to sign reset convotag T={}", tag);
      return;
    }
    m_SendQueue.tryPushBack(
        SendEvent_t{std::make_shared<routing::PathTransferMessage>(f, from), std::move(p)});
  }

  void
  Endpoint::ResetConvoTag(ConvoTag tag, path::Path_ptr p, PathID_t from)
  {
    log::warning(logcat, "invalidating convotag T={}", tag);
    RemoveConvoTag(tag);
    SendResetConvoTag(tag, std::move(p), from);
  }

  runtime::Task<void>
  Endpoint::HandleHiddenServiceFrame(path::Path_ptr p, service::ProtocolFrame frame)
  {
    auto self = GetSelf();
    co_await m_Actor.schedule();
    if (frame.R)
    {
      // handle discard
      ServiceInfo si;
      if (!GetSenderFor(frame.T, si))
        co_return;
      // verify source
      if (!frame.Verify(si))
        co_return;
      // remove convotag it doesn't exist
      log::warning(logcat, "remove convotag T={} R={} from {}", frame.T, frame.R, si.Addr());
      RemoveConvoTag(frame.T);
      co_return;
    }
    if (not co_await frame.AsyncDecryptAndVerify(Router()->loop(), p, m_Identity, this, false))
    {
      if (not frame.T.IsZero() and not HasConvoTag(frame.T))
        SendResetConvoTag(frame.T, std::move(p), frame.F);
    }
  }

  void
  Endpoint::HandlePathDied(path::Path_ptr p)
  {
    path::Builder::HandlePathDied(p);
    if (p and p->SupportsAllRoles(path::ePathRoleIntro))
    {
      m_Actor.dispatch([weak = GetWeak(), self = this]() -> runtime::Task<void> {
        if (auto k = weak.lock())
          co_await self->ManualRebuild(1, self->GetRoles());
      });
      RegenAndPublishIntroSet();
    }
  }

  bool
  Endpoint::OnLookup(
      const Address& addr,
      std::optional<IntroSet> introset,
      const RouterID& endpoint,
      llarp_time_t timeLeft,
      uint64_t relayOrder)
  {
    // tell all our existing remote sessions about this introset update

    const auto now = Router()->Now();
    if (introset)
    {
      auto& sessions = m_state->m_RemoteSessions;
      auto range = sessions.equal_range(addr);
      auto itr = range.first;
      while (itr != range.second)
      {
        itr->second->OnIntroSetUpdate(addr, introset, endpoint, timeLeft, relayOrder);
        // we got a successful lookup
        if (itr->second->ReadyToSend() and not introset->IsExpired(now))
        {
          InformPathToService(addr, itr->second.get());
        }
        ++itr;
      }
    }
    auto& fails = m_state->m_ServiceLookupFails;
    if (not introset or introset->IsExpired(now))
    {
      log::error(
          logcat,
          "{} failed to lookup {} from {} order={}",
          Name(),
          addr.ToString(),
          endpoint,
          relayOrder);
      fails[endpoint] = fails[endpoint] + 1;

      const auto pendingForAddr = std::ranges::count_if(
          m_state->m_PendingLookups,
          [addr](const auto& item) -> bool { return item.second->IsFor(addr); });

      // a sibling lookup may already have created a session; do not fail waiters
      // while that handshake is still in progress.
      if (pendingForAddr == 0 and m_state->m_RemoteSessions.count(addr) == 0)
      {
        m_IntrosetLookupFilter.Remove(addr);
        InformPathToService(addr, nullptr);
      }
      return false;
    }
    // check for established outbound context

    if (m_state->m_RemoteSessions.count(addr) > 0)
      return true;

    PutNewOutboundContext(*introset, timeLeft);
    return true;
  }

  void
  Endpoint::MarkAddressOutbound(AddressVariant_t addr)
  {
    if (auto* ptr = std::get_if<Address>(&addr))
      m_state->m_OutboundSessions.insert(*ptr);
  }

  bool
  Endpoint::WantsOutboundSession(const Address& addr) const
  {
    return m_state->m_OutboundSessions.count(addr) > 0;
  }

  void
  Endpoint::InformPathToService(const Address remote, OutboundContext* ctx)
  {
    auto& serviceLookups = m_state->m_PendingServiceLookups;
    std::vector<ServiceLookupWaiter*> waiters;
    auto [first, last] = serviceLookups.equal_range(remote);
    for (auto itr = first; itr != last; ++itr)
      waiters.push_back(itr->second);
    serviceLookups.erase(remote);
    for (auto* w : waiters)
    {
      w->ctx = ctx;
      w->handle.resume();
    }
  }

  namespace
  {
    struct IntrosetLookupJoin
    {
      std::atomic<size_t> remaining{0};
      std::atomic<void*> waiter{nullptr};

      static void*
      done_sentinel() noexcept
      {
        return reinterpret_cast<void*>(uintptr_t{1});
      }

      void
      arrive()
      {
        if (remaining.fetch_sub(1, std::memory_order_acq_rel) != 1)
          return;
        if (void* addr = waiter.exchange(done_sentinel(), std::memory_order_acq_rel);
            addr != nullptr and addr != done_sentinel())
        {
          std::coroutine_handle<>::from_address(addr).resume();
        }
      }

      struct Awaiter
      {
        IntrosetLookupJoin& join;

        bool
        await_ready() const noexcept
        {
          return join.remaining.load(std::memory_order_acquire) == 0;
        }

        bool
        await_suspend(std::coroutine_handle<> h) noexcept
        {
          void* expected = nullptr;
          return join.waiter.compare_exchange_strong(
              expected, h.address(), std::memory_order_acq_rel, std::memory_order_acquire);
        }

        void
        await_resume() const noexcept
        {}
      };

      Awaiter
      operator co_await() noexcept
      {
        return Awaiter{*this};
      }
    };

    struct IntrosetLookupJoinGuard
    {
      std::shared_ptr<IntrosetLookupJoin> join;

      explicit IntrosetLookupJoinGuard(std::shared_ptr<IntrosetLookupJoin> j) noexcept
          : join{std::move(j)}
      {}

      IntrosetLookupJoinGuard(const IntrosetLookupJoinGuard&) = delete;
      IntrosetLookupJoinGuard&
      operator=(const IntrosetLookupJoinGuard&) = delete;

      ~IntrosetLookupJoinGuard()
      {
        if (join)
          join->arrive();
      }
    };
  }  // namespace

  runtime::Task<void>
  Endpoint::CollectIntrosetLookupsOnPath(
      Address remote,
      path::Path_ptr path,
      uint64_t order,
      llarp_time_t timeout,
      std::vector<IntroSetLookup>& found)
  {
    auto self = GetSelf();
    static constexpr size_t RequestsPerLookup = 2;
    const dht::Key_t location = remote.ToKey();
    for (size_t count = 0; count < RequestsPerLookup; ++count)
    {
      const auto thisOrder = order + count;
      auto* job = new HiddenServiceAddressLookup(
          this,
          location,
          PubKey{remote.as_array()},
          path->Endpoint(),
          thisOrder,
          GenTXID(),
          timeout + (2 * path->intro.latency) + IntrosetLookupGraceInterval);
      log::info(
          logcat,
          "doing lookup for {} via {} at {} order={}",
          remote,
          path->Endpoint(),
          location,
          thisOrder);
      auto res = co_await job->Run(path, Router());
      if (not co_await m_Actor.schedule())
        co_return;
      if (not res or not res->introset or res->introset->IsExpired(Now()))
        continue;
      found.push_back(IntroSetLookup{std::move(*res->introset), res->endpoint, res->relayOrder});
    }
  }

  runtime::Task<std::vector<IntroSetLookup>>
  Endpoint::SendIntrosetLookups(Address remote, llarp_time_t timeout)
  {
    auto self = GetSelf();
    if (not co_await m_Actor.schedule())
      co_return {};

    static constexpr size_t NumParallelLookups = 2;
    static constexpr size_t RequestsPerLookup = 2;

    const auto paths = GetManyPathsWithUniqueEndpoints(this, NumParallelLookups);
    if (paths.empty())
      co_return {};
    if (not m_IntrosetLookupFilter.Insert(remote))
      co_return {};

    auto join = std::make_shared<IntrosetLookupJoin>();
    auto foundPtr = std::make_shared<std::vector<IntroSetLookup>>();
    join->remaining.store(paths.size(), std::memory_order_release);
    uint64_t order = 0;
    for (const auto& path : paths)
    {
      const auto startOrder = order;
      order += RequestsPerLookup;
      auto guard = std::make_shared<IntrosetLookupJoinGuard>(join);
      m_Actor.dispatch(
          [weak = GetWeak(),
           this,
           remote,
           path,
           startOrder,
           timeout,
           foundPtr,
           g = std::move(guard)]() mutable -> runtime::Task<void> {
            (void)g;
            auto keepalive = weak.lock();
            if (not keepalive)
              co_return;
            co_await CollectIntrosetLookupsOnPath(remote, path, startOrder, timeout, *foundPtr);
          });
    }
    co_await *join;
    if (not m_Actor.on_actor() and not m_Actor.running())
      co_return *foundPtr;
    if (not co_await m_Actor.schedule())
      co_return *foundPtr;
    if (foundPtr->empty())
      m_IntrosetLookupFilter.Remove(remote);
    co_return std::move(*foundPtr);
  }

  runtime::Task<OutboundContext*>
  Endpoint::EnsurePathToService(Address remote, llarp_time_t timeout)
  {
    auto self = GetSelf();
    if (not co_await m_Actor.schedule())
      co_return nullptr;

    if (not WantsOutboundSession(remote))
      co_return nullptr;

    const auto deadline = Now() + timeout;

    auto readySession = [this, remote]() -> OutboundContext* {
      auto [first, last] = m_state->m_RemoteSessions.equal_range(remote);
      for (auto itr = first; itr != last; ++itr)
      {
        if (itr->second->ReadyToSend())
          return itr->second.get();
      }
      return nullptr;
    };

    while (true)
    {
      if (auto* ctx = readySession())
      {
        InformPathToService(remote, ctx);
        co_return ctx;
      }

      const bool hasPending = std::ranges::any_of(
          m_state->m_PendingLookups,
          [remote](const auto& item) { return item.second->IsFor(remote); });
      const bool hasSession = m_state->m_RemoteSessions.count(remote) > 0;
      if (not hasPending and not hasSession)
      {
        const auto remaining = deadline > Now() ? deadline - Now() : 0s;
        if (remaining > 0s)
        {
          auto introsets = co_await SendIntrosetLookups(remote, remaining);
          if (not co_await m_Actor.schedule())
            co_return nullptr;
          for (auto& lookup : introsets)
            OnLookup(
                remote, std::move(lookup.introset), lookup.endpoint, remaining, lookup.relayOrder);
        }
      }

      if (Now() >= deadline)
        break;

      auto slice = deadline - Now();
      if (slice > IntrosetLookupCooldown)
        slice = IntrosetLookupCooldown;
      if (slice <= 0s)
        break;
      co_await Loop()->sleep(slice, m_Actor);
      if (not m_Actor.on_actor())
        co_return nullptr;
    }

    if (auto* ctx = readySession())
    {
      InformPathToService(remote, ctx);
      co_return ctx;
    }
    log::warning(logcat, "{} timed out ensuring path to {}", Name(), remote.ToString());
    co_return nullptr;
  }

  void
  Endpoint::SRVRecordsChanged()
  {
    auto& introset = introSet();
    introset.SRVs.clear();
    for (const auto& srv : SRVRecords())
      introset.SRVs.emplace_back(srv.toTuple());

    RegenAndPublishIntroSet();
  }

  runtime::Task<std::pair<std::shared_ptr<exit::BaseSession>, ConvoTag>>
  Endpoint::EnsurePathToSNode(RouterID snode)
  {
    auto self = GetSelf();
    co_await m_Actor.schedule();

    auto& nodeSessions = m_state->m_SNodeSessions;

    if (nodeSessions.count(snode) == 0)
    {
      const auto src = net::TruncateV6(GetIfAddr());
      const auto dst = net::TruncateV6(ObtainIPForAddr(snode));

      class SNodePacketSink final : public vpn::IPacketSink
      {
        Endpoint* m_Endpoint;
        RouterID m_SNode;
        net::ipv4addr_t m_Src;
        net::ipv4addr_t m_Dst;

       public:
        SNodePacketSink(Endpoint* ep, RouterID snode, net::ipv4addr_t src, net::ipv4addr_t dst)
            : m_Endpoint{ep}, m_SNode{snode}, m_Src{src}, m_Dst{dst}
        {}

        runtime::Task<bool>
        WritePackets(std::span<const std::span<const byte_t>> packets) override
        {
          bool ok = true;
          for (const auto& buf : packets)
          {
            try
            {
              net::IPPacket pkt;
              if (not pkt.Load(buf))
              {
                ok = false;
                continue;
              }
              pkt.UpdateIPv4Address(m_Src, m_Dst);
              /// TODO: V6
              auto itr = m_Endpoint->m_state->m_SNodeSessions.find(m_SNode);
              if (itr == m_Endpoint->m_state->m_SNodeSessions.end())
                co_return false;
              if (const auto maybe = itr->second->CurrentPath())
              {
                if (not m_Endpoint->HandleInboundPacket(
                        ConvoTag{maybe->as_array()}, pkt.ConstBuffer(), ProtocolType::TrafficV4, 0))
                  ok = false;
              }
              else
                ok = false;
            }
            catch (std::exception& e)
            {
              log::warning(logcat, "exit::SNodeSession WritePackets(): {}", e.what());
              ok = false;
            }
          }
          co_return ok;
        }
      };

      auto session = std::make_shared<exit::SNodeSession>(
          snode,
          std::make_shared<SNodePacketSink>(this, snode, src, dst),
          Router(),
          1,
          numHops,
          false,
          this);
      m_state->m_SNodeSessions[snode] = session;
    }
    EnsureRouterIsKnown(snode);
    auto itr = nodeSessions.find(snode);
    if (itr == nodeSessions.end() or not itr->second)
      co_return {nullptr, ConvoTag{}};

    auto session = itr->second;
    if (session->IsReady())
    {
      if (auto cur = session->CurrentPath())
        co_return {session, ConvoTag{cur->as_array()}};
      co_return {nullptr, ConvoTag{}};
    }

    if (not session->BuildCooldownHit(Now()))
    {
      m_Actor.dispatch([session]() -> runtime::Task<void> { co_await session->BuildOne(); });
    }

    auto ready = co_await session->WaitReady();
    co_await m_Actor.schedule();
    if (ready)
    {
      if (auto cur = ready->CurrentPath())
        co_return {ready, ConvoTag{cur->as_array()}};
    }
    co_return {nullptr, ConvoTag{}};
  }

  bool
  Endpoint::SendToOrQueue(ConvoTag tag, std::span<const byte_t> pkt, ProtocolType t)
  {
    if (tag.IsZero())
    {
      log::warning(logcat, "SendToOrQueue failed: convo tag is zero");
      return false;
    }
    log::debug(logcat, "{} send {} bytes on T={}", Name(), pkt.size(), tag);
    if (auto maybe = GetEndpointWithConvoTag(tag))
    {
      if (auto* ptr = std::get_if<Address>(&*maybe))
      {
        if (*ptr == m_Identity.pub.Addr())
        {
          ConvoTagTX(tag);
          m_state->m_Router->TriggerPump();
          if (not HandleInboundPacket(tag, pkt, t, 0))
            return false;
          ConvoTagRX(tag);
          return true;
        }
      }
      if (not SendToOrQueue(*maybe, pkt, t))
        return false;
      return true;
    }
    log::debug(logcat, "SendToOrQueue failed: no endpoint for convo tag {}", tag);
    return false;
  }

  bool
  Endpoint::SendToOrQueue(ConvoTag tag, std::vector<byte_t>& pkt, ProtocolType t)
  {
    if (tag.IsZero())
    {
      log::warning(logcat, "SendToOrQueue failed: convo tag is zero");
      return false;
    }
    log::debug(logcat, "{} send {} bytes on T={}", Name(), pkt.size(), tag);
    if (auto maybe = GetEndpointWithConvoTag(tag))
    {
      if (auto* ptr = std::get_if<Address>(&*maybe))
      {
        if (*ptr == m_Identity.pub.Addr())
        {
          ConvoTagTX(tag);
          m_state->m_Router->TriggerPump();
          if (not HandleInboundPacket(tag, std::span<const byte_t>{pkt}, t, 0))
            return false;
          ConvoTagRX(tag);
          return true;
        }
      }
      if (not SendToOrQueue(*maybe, std::move(pkt), t))
        return false;
      return true;
    }
    log::debug(logcat, "SendToOrQueue failed: no endpoint for convo tag {}", tag);
    return false;
  }

  bool
  Endpoint::SendToOrQueue(ConvoTag tag, std::vector<byte_t>&& pkt, ProtocolType t)
  {
    return SendToOrQueue(tag, pkt, t);
  }

  runtime::Task<void>
  Endpoint::SendToSNodeAsync(RouterID addr, std::shared_ptr<net::IPPacket> pkt, ProtocolType t)
  {
    auto self = GetSelf();
    auto [s, tag] = co_await EnsurePathToSNode(addr);
    co_await m_Actor.schedule();
    if (s)
    {
      s->SendPacketToRemote(pkt->ConstBuffer(), t);
      Router()->TriggerPump();
    }
  }

  bool
  Endpoint::SendToOrQueue(const RouterID& addr, std::span<const byte_t> buf, ProtocolType t)
  {
    log::trace(logcat, "SendToOrQueue: sending to snode {}", addr);
    auto pkt = std::make_shared<net::IPPacket>();
    if (!pkt->Load(buf))
      return false;
    m_Actor.dispatch([this, addr, pkt = std::move(pkt), t]() mutable {
      return SendToSNodeAsync(addr, std::move(pkt), t);
    });
    return true;
  }

  bool
  Endpoint::SendToOrQueue(const RouterID& addr, std::vector<byte_t>&& buf, ProtocolType t)
  {
    log::trace(logcat, "SendToOrQueue: sending to snode {}", addr);
    if (buf.empty())
      return false;
    auto pkt = std::make_shared<net::IPPacket>(std::move(buf));
    if (pkt->empty())
      return false;
    m_Actor.dispatch([this, addr, pkt = std::move(pkt), t]() mutable {
      return SendToSNodeAsync(addr, std::move(pkt), t);
    });
    return true;
  }

  runtime::Task<void>
  Endpoint::Pump(llarp_time_t now)
  {
    auto self = GetSelf();
    if (not co_await m_Actor.schedule())
      co_return;
    // Handle inbound traffic sorted by seqno within each conversation and interleaved
    // round-robin across conversations so lower-seqno clients cannot starve higher-seqno ones.
    for (const auto& msg_ptr : util::OrderRoundRobinByFlow(
             m_InboundTrafficQueue.drain(),
             m_InboundDrainCursor,
             [](const ProtocolMessagePtr& m) { return m->tag; },
             [](const ProtocolMessagePtr& a, const ProtocolMessagePtr& b) {
               return a->seqno < b->seqno;
             }))
    {
      auto& msg = *msg_ptr;
      log::debug(
          logcat,
          "{} handle inbound packet on {} {} bytes seqno={}",
          Name(),
          msg.tag,
          msg.payload.size(),
          msg.seqno);
      if (HandleInboundPacket(msg.tag, std::move(msg.payload), msg.proto, msg.seqno))
      {
        ConvoTagRX(msg.tag);
      }
      else
      {
        log::warning(logcat, "Failed to handle inbound message");
      }
    }

    // TODO: locking on this container
    std::vector<Address> deadAddrs;
    std::vector<std::shared_ptr<OutboundContext>> toFlush;
    for (auto itr = m_state->m_RemoteSessions.begin(); itr != m_state->m_RemoteSessions.end();)
    {
      if (itr->second->Pump(now))
      {
        deadAddrs.push_back(itr->first);
        itr->second->Stop();
        RemoveConvoTag(itr->second->currentConvoTag);
        m_state->m_DeadSessions.emplace(itr->first, itr->second);
        itr = m_state->m_RemoteSessions.erase(itr);
      }
      else
      {
        toFlush.push_back(itr->second);
        ++itr;
      }
    }
    for (auto& ctx : toFlush)
    {
      co_await ctx->FlushUpstreamAsync();
      if (not co_await m_Actor.schedule())
        co_return;
    }
    for (const auto& addr : deadAddrs)
    {
      if (m_state->m_RemoteSessions.count(addr) == 0)
      {
        const bool hasPending = std::ranges::any_of(
            m_state->m_PendingLookups,
            [addr](const auto& item) { return item.second->IsFor(addr); });
        if (not hasPending)
          InformPathToService(addr, nullptr);
      }
    }
    try
    {
      // send downstream packets to user for snode, writes on TUN.
      for (const auto& [router, session] : m_state->m_SNodeSessions)
        session->FlushDownstream();
      // send upstream traffic to snode from what is currently queued.
      for (const auto& [router, session] : m_state->m_SNodeSessions)
        session->FlushUpstream();
    }
    catch (std::exception& e)
    {
      log::warning(logcat, "Pump() Flush: {}", e.what());
    }

    // Send queue flush: preserve sequence ordering within each conversation while
    // interleaving round-robin across conversations.
    auto pendingSends = m_SendQueue.drain();
    for (const auto& item : pendingSends)
      m_Overhead.RecordOverhead(*item.first);
    std::vector<ConvoTag> sentTags;
    auto orderedSends = util::OrderRoundRobinByFlow(
        std::move(pendingSends),
        m_SendDrainCursor,
        [](const SendEvent_t& e) { return e.first->T.T; },
        [](const SendEvent_t& a, const SendEvent_t& b) { return a.first->S < b.first->S; });
    if (not orderedSends.empty())
    {
      runtime::Actor* current_actor = &m_Actor;
      for (auto& item : orderedSends)
      {
        auto& path = item.second;
        auto& msg = item.first;
        auto& path_actor = path->owningActor();
        if (&path_actor != current_actor)
        {
          if (not co_await path_actor.schedule())
            co_return;
          current_actor = &path_actor;
        }
        msg->S = path->NextSeqNo();
        if (co_await path->SendRoutingMessage(*msg, Router()))
          sentTags.push_back(msg->T.T);
      }
      if (current_actor != &m_Actor)
      {
        if (not co_await m_Actor.schedule())
          co_return;
      }
    }
    for (const auto& tag : sentTags)
      ConvoTagTX(tag);
  }

  std::optional<ConvoTag>
  Endpoint::GetBestConvoTagFor(std::variant<Address, RouterID> remote) const
  {
    // get convotag with lowest estimated RTT
    if (auto ptr = std::get_if<Address>(&remote))
    {
      llarp_time_t rtt = 30s;
      std::optional<ConvoTag> ret = std::nullopt;
      for (const auto& [tag, session] : Sessions())
      {
        if (tag.IsZero())
          continue;
        if (session.remote.Addr() == *ptr)
        {
          if (*ptr == m_Identity.pub.Addr())
          {
            return tag;
          }
          if (session.inbound)
          {
            auto path = GetPathByRouter(session.replyIntro.router);
            // if we have no path to the remote router that's fine still use it just in case this
            // is the ONLY one we have
            if (path == nullptr)
            {
              if (not ret)
                ret = tag;
              continue;
            }

            if (path and path->IsReady())
            {
              const auto rttEstimate = (session.replyIntro.latency + path->intro.latency) * 2;
              if (rttEstimate < rtt)
              {
                ret = tag;
                rtt = rttEstimate;
              }
            }
          }
          else
          {
            auto range = m_state->m_RemoteSessions.equal_range(*ptr);
            bool foundReady = false;
            auto itr = range.first;
            while (itr != range.second)
            {
              if (itr->second->ReadyToSend() and itr->second->estimatedRTT > 0s)
              {
                foundReady = true;
                if (itr->second->estimatedRTT < rtt)
                {
                  ret = tag;
                  rtt = itr->second->estimatedRTT;
                }
              }
              itr++;
            }
            // incoming handshake on a mapped outbound peer is stored as
            // inbound=false with no OutboundContext; still a usable convo.
            if (not foundReady and not ret)
              ret = tag;
          }
        }
      }
      return ret;
    }
    if (auto* ptr = std::get_if<RouterID>(&remote))
    {
      auto itr = m_state->m_SNodeSessions.find(*ptr);
      if (itr == m_state->m_SNodeSessions.end())
        return std::nullopt;
      if (auto maybe = itr->second->CurrentPath())
        return ConvoTag{maybe->as_array()};
    }
    return std::nullopt;
  }

  std::optional<ConvoTag>
  Endpoint::GetBestInboundConvoTagFor(const Address& remote) const
  {
    llarp_time_t rtt = 30s;
    std::optional<ConvoTag> ret = std::nullopt;
    for (const auto& [tag, session] : Sessions())
    {
      if (tag.IsZero() or not session.inbound or session.remote.Addr() != remote)
        continue;
      if (remote == m_Identity.pub.Addr())
        return tag;
      auto path = GetPathByRouter(session.replyIntro.router);
      if (path == nullptr)
      {
        if (not ret)
          ret = tag;
        continue;
      }
      if (path->IsReady())
      {
        const auto rttEstimate = (session.replyIntro.latency + path->intro.latency) * 2;
        if (rttEstimate < rtt)
        {
          ret = tag;
          rtt = rttEstimate;
        }
      }
    }
    return ret;
  }

  runtime::Task<std::optional<ConvoTag>>
  Endpoint::EnsurePathTo(std::variant<Address, RouterID> addr, llarp_time_t timeout)
  {
    auto self = GetSelf();
    co_await m_Actor.schedule();

    if (auto ptr = std::get_if<Address>(&addr))
    {
      if (*ptr == m_Identity.pub.Addr())
      {
        ConvoTag tag{};

        if (auto maybe = GetBestConvoTagFor(*ptr))
          tag = *maybe;
        else
          Randomize(tag);
        PutSenderFor(tag, m_Identity.pub, true);
        ConvoTagTX(tag);
        Sessions()[tag].forever = true;
        co_return tag;
      }
      if (auto maybe = GetBestConvoTagFor(*ptr))
        co_return maybe;

      if (not WantsOutboundSession(*ptr))
      {
        // we don't want to connect back to inbound sessions
        co_return std::nullopt;
      }

      auto* ctx = co_await EnsurePathToService(*ptr, timeout);
      co_await m_Actor.schedule();
      if (ctx)
        co_return ctx->currentConvoTag;
      co_return std::nullopt;
    }
    if (auto ptr = std::get_if<RouterID>(&addr))
    {
      auto [session, tag] = co_await EnsurePathToSNode(*ptr);
      co_await m_Actor.schedule();
      if (session)
        co_return tag;
      co_return std::nullopt;
    }
    co_return std::nullopt;
  }

  void
  Endpoint::FlushPendingTraffic()
  {
    struct PendingRemote
    {
      Address remote{};
      ConvoTag tag{};
      path::Path_ptr path;
      SharedSecret key{};
      Introduction replyIntro{};
      std::deque<PendingBuffer> ackPending;
      std::deque<PendingBuffer> dataPending;
    };

    std::unordered_set<Address> sent{};
    std::vector<PendingRemote> ready;
    ready.reserve(m_state->m_PendingTraffic.size());

    for (auto& [remote, pkts] : m_state->m_PendingTraffic)
    {
      // sanity check.
      if (not HasInboundConvo(remote))
        continue;

      std::shared_ptr<path::Path> p;
      ConvoTag tag{};
      // the remote guy's intro
      Introduction replyIntro{};
      SharedSecret K{};
      if (const auto maybe = GetBestInboundConvoTagFor(remote))
      {
        tag = *maybe;
      }
      else
        continue;

      if (not GetCachedSessionKeyFor(tag, K))
      {
        log::error(
            logcat, "{} no cached key for inbound session from {} T={}", Name(), remote, tag);
        continue;
      }
      if (not GetReplyIntroFor(tag, replyIntro))
      {
        log::error(
            logcat, "{} no reply intro for inbound session from {} T={}", Name(), remote, tag);
        continue;
      }
      // spread return conversations across all ready paths ending at replyIntro.router
      p = GetPathByRouterForKey(
          replyIntro.router, static_cast<uint64_t>(std::hash<ConvoTag>{}(tag)));

      if (not p)
      {
        log::warning(
            logcat,
            "{} has no path for intro router {} for inbound convo T={}",
            Name(),
            RouterID{replyIntro.router},
            tag);
        continue;
      }

      std::deque<PendingBuffer> ackPending;
      std::deque<PendingBuffer> dataPending;
      for (auto& pkt : pkts)
      {
        if (net::IsSmallTCPControlPacket(pkt.payload))
          ackPending.emplace_back(std::move(pkt));
        else
          dataPending.emplace_back(std::move(pkt));
      }

      if (ackPending.empty() and dataPending.empty())
        continue;

      sent.emplace(remote);
      ready.push_back(
          PendingRemote{
              .remote = remote,
              .tag = tag,
              .path = std::move(p),
              .key = K,
              .replyIntro = replyIntro,
              .ackPending = std::move(ackPending),
              .dataPending = std::move(dataPending)});
    }

    for (const auto& addr : sent)
      m_state->m_PendingTraffic.erase(addr);

    static constexpr size_t MaxChunkPayloadBytes = constants::service_proto_message_max_size - 256;
    static constexpr size_t MaxAckRawBytes = 192;

    auto dispatchNextChunk = [&](PendingRemote& item) -> bool {
      const bool canAck = not item.ackPending.empty()
          and m_InFlightAckBatches[item.tag] < MaxInFlightAckBatchesPerConvo;
      const bool canData = not item.dataPending.empty()
          and m_InFlightSendBatches[item.tag] < MaxInFlightSendBatchesPerConvo;
      if (not canAck and not canData)
        return false;

      const bool useAck = canAck;
      auto& src = useAck ? item.ackPending : item.dataPending;
      auto& inFlight = useAck ? m_InFlightAckBatches[item.tag] : m_InFlightSendBatches[item.tag];

      std::deque<ProtocolMessage> chunk;
      size_t approx_bytes = 0;
      while (not src.empty())
      {
        const size_t raw_size = src.front().payload.size();
        const size_t step_bytes = useAck ? raw_size : (raw_size + 256);
        const size_t max_bytes = useAck ? MaxAckRawBytes : MaxChunkPayloadBytes;
        if (not chunk.empty() and approx_bytes + step_bytes > max_bytes)
          break;
        auto maybeSeq = GetSeqNoForConvo(item.tag);
        if (not maybeSeq)
        {
          log::warning(
              logcat, "{} could not set sequence number, no session T={}", Name(), item.tag);
          item.ackPending.clear();
          item.dataPending.clear();
          return false;
        }
        auto& msg = chunk.emplace_back();
        msg.PutBuffer(std::move(src.front().payload));
        msg.proto = src.front().protocol;
        msg.introReply = item.path->intro;
        msg.sender = m_Identity.pub;
        msg.seqno = *maybeSeq;
        approx_bytes += step_bytes;
        src.pop_front();
      }
      if (chunk.empty())
        return false;

      ++inFlight;
      auto ticket = useAck ? m_OrderedAckSend.AllocateTicket(item.tag)
                           : m_OrderedSend.AllocateTicket(item.tag);
      Loop()->spawn(FlushPendingTrafficBatchAsync(
          GetSelf(),
          std::move(ticket),
          std::move(chunk),
          item.path,
          item.key,
          item.replyIntro,
          item.tag,
          useAck ? RELAY_ACK_PRIORITY : uint16_t{0},
          useAck));
      const bool moreAck = not item.ackPending.empty()
          and m_InFlightAckBatches[item.tag] < MaxInFlightAckBatchesPerConvo;
      const bool moreData = not item.dataPending.empty()
          and m_InFlightSendBatches[item.tag] < MaxInFlightSendBatchesPerConvo;
      return moreAck or moreData;
    };

    util::DrainRoundRobinBuckets(
        ready,
        m_PendingFlushCursor,
        [](const PendingRemote& a, const PendingRemote& b) { return a.tag < b.tag; },
        dispatchNextChunk);

    // Re-queue any overflow that hit the per-conversation in-flight cap, keeping ACKs ahead of
    // bulk data so return ACKs are never starved behind a single heavy sender.
    for (auto& item : ready)
    {
      if (item.ackPending.empty() and item.dataPending.empty())
        continue;
      auto& dst = m_state->m_PendingTraffic[item.remote];
      for (auto& pkt : item.ackPending)
        dst.emplace_back(std::move(pkt));
      for (auto& pkt : item.dataPending)
        dst.emplace_back(std::move(pkt));
    }
  }

  void
  Endpoint::TriggerOrderedSendFlush()
  {
    if (not m_Actor.running())
    {
      m_OrderedAckSend.CancelScheduledFlush();
      m_OrderedSend.CancelScheduledFlush();
      return;
    }
    m_Actor.dispatch([weak = GetWeak(), self = this]() -> runtime::Task<void> {
      auto keepalive = weak.lock();
      if (not keepalive)
        co_return;
      self->FlushOrderedSend();
    });
  }

  void
  Endpoint::FlushOrderedSend()
  {
    auto* r = Router();
    bool freedInFlight = false;
    auto deliverBatch = [this, r, &freedInFlight](
                            std::unordered_map<ConvoTag, size_t>& inFlightMap,
                            EncodedSendBatch&& batch) {
      if (auto itr = inFlightMap.find(batch.tag); itr != inFlightMap.end())
      {
        if (itr->second <= 1)
          inFlightMap.erase(itr);
        else
          --itr->second;
        freedInFlight = true;
      }
      for (auto& ev : batch.events)
      {
        if (not ev.path or not ev.path->IsReady())
          continue;
        const auto overhead = ev.overhead;
        const auto total_size = ev.total_size;
        const auto tag = ev.tag;
        const auto priority = ev.priority;
        const uint64_t rawHash = static_cast<uint64_t>(std::hash<ConvoTag>{}(tag));
        const uint64_t flowKey = rawHash ? rawHash : uint64_t{1};
        auto& pathActor = ev.path->owningActor();
        if (&pathActor == &m_Actor)
        {
          if (ev.path->SubmitEncodedUpstream(std::move(ev.payload), ev.nonce, r, priority, flowKey))
          {
            m_Overhead.RecordOverhead(overhead, total_size);
            ConvoTagTX(tag);
          }
        }
        else
        {
          auto path = std::move(ev.path);
          pathActor.dispatch([p = path,
                              payload = std::move(ev.payload),
                              nonce = ev.nonce,
                              r,
                              priority,
                              flowKey]() mutable {
            p->SubmitEncodedUpstream(std::move(payload), nonce, r, priority, flowKey);
          });
          m_Overhead.RecordOverhead(overhead, total_size);
          ConvoTagTX(tag);
        }
      }
    };

    // Drain pure TCP ACK batches ahead of bulk data batches so ACKs never wait behind bulk
    // encryption completions.
    const auto ackDeadline = m_OrderedAckSend.Drain(
        [&](EncodedSendBatch&& batch) { deliverBatch(m_InFlightAckBatches, std::move(batch)); });
    const auto dataDeadline = m_OrderedSend.Drain(
        [&](EncodedSendBatch&& batch) { deliverBatch(m_InFlightSendBatches, std::move(batch)); });

    std::optional<decltype(m_OrderedSend)::TimePoint> deadline = ackDeadline;
    if (dataDeadline and (not deadline or *dataDeadline < *deadline))
      deadline = dataDeadline;

    if (freedInFlight and not m_state->m_PendingTraffic.empty())
      TriggerTrafficFlush();
    if (deadline and not m_OrderedSendRetryArmed and m_Actor.running())
    {
      if (auto loop = Loop())
      {
        const auto now = decltype(m_OrderedSend)::Clock::now();
        const auto delay =
            *deadline > now ? std::chrono::duration_cast<llarp_time_t>(*deadline - now) + 1ms : 1ms;
        m_OrderedSendRetryArmed = true;
        loop->spawn(RetryOrderedSendAfter(delay));
      }
    }
  }

  runtime::Task<void>
  Endpoint::RetryOrderedSendAfter(llarp_time_t delay)
  {
    auto keepalive = GetSelf();
    if (auto loop = Loop())
      co_await loop->sleep(delay, m_Actor);
    if (not m_Actor.running() or not co_await m_Actor.schedule())
      co_return;
    m_OrderedSendRetryArmed = false;
    FlushOrderedSend();
  }

  runtime::Task<void>
  Endpoint::FlushPendingTrafficBatchAsync(
      std::shared_ptr<path::PathSet> epRef,
      thread::KeyedTicket ticket,
      std::deque<ProtocolMessage> msgs,
      path::Path_ptr p,
      SharedSecret K,
      Introduction replyIntro,
      ConvoTag tag,
      uint16_t priority,
      bool isAck)
  {
    const auto origin_path_id = p->intro.pathID;
    co_await Router()->ScheduleWork();
    std::vector<EncodedSendEvent> events;
    size_t initial_sz = msgs.size();
    size_t iters{};
    while (not msgs.empty())
    {
      if (iters and msgs.size() == initial_sz)
        break;
      initial_sz = msgs.size();
      ++iters;
      routing::PathTransferMessage transfer{};
      ProtocolFrame& f = transfer.T;
      f.R = 0;

      Randomize(f.N);
      Zero(f.C);
      f.R = 0;
      Randomize(transfer.Y);
      f.T = tag;
      f.S = msgs[0].seqno;
      f.F = origin_path_id;
      transfer.P = replyIntro.pathID;
      transfer.S = p->NextSeqNo();
      if (not transfer.T.EncryptAndSign(msgs, K, m_Identity))
      {
        log::error(logcat, "failed to encrypt and sign for session T={}", transfer.T.T);
        break;
      }
      EncodedSendEvent ev;
      ev.overhead = overhead_for(transfer);
      ev.total_size = total_size_for(transfer);
      if (not path::Path::EncodeRoutingMessage(transfer, ev.payload, ev.nonce))
        continue;
      if (p->SupportsRelayECN())
        SetTunnelNonceFlags(ev.nonce, ClearTunnelECNCE());
      ev.path = p;
      ev.tag = tag;
      ev.priority = priority;
      events.emplace_back(std::move(ev));
    }
    auto& queue = isAck ? m_OrderedAckSend : m_OrderedSend;
    queue.Complete(
        tag,
        std::move(ticket),
        EncodedSendBatch{.tag = tag, .events = std::move(events)},
        [this]() { TriggerOrderedSendFlush(); });
    (void)epRef;
  }

  runtime::Task<void>
  Endpoint::FlushPendingTrafficForService(Address remote)
  {
    auto self = GetSelf();
    auto* ctx = co_await EnsurePathToService(remote, PathAlignmentTimeout());
    if (not m_Actor.on_actor() and not m_Actor.running())
      co_return;
    if (not co_await m_Actor.schedule())
      co_return;
    if (ctx)
    {
      if (auto itr = m_state->m_PendingTraffic.find(remote); itr != m_state->m_PendingTraffic.end())
      {
        for (auto& pending : itr->second)
          ctx->SendPacketToRemote(std::move(pending.payload), pending.protocol);
      }
    }
    else
    {
      log::warning(logcat, "no path made to {}", remote);
    }
    m_state->m_PendingTraffic.erase(remote);
  }

  bool
  Endpoint::SendToOrQueue(const Address& remote, std::span<const byte_t> data, ProtocolType t)
  {
    if (data.empty())
    {
      log::trace(logcat, "SendToOrQueue: dropping because data is empty");
      return false;
    }
    return SendToOrQueue(remote, std::vector<byte_t>{data.begin(), data.end()}, t);
  }

  bool
  Endpoint::SendToOrQueue(const Address& remote, std::vector<byte_t>&& data, ProtocolType t)
  {
    log::trace(logcat, "SendToOrQueue: sending to address {}", remote);
    if (data.empty())
    {
      log::trace(logcat, "SendToOrQueue: dropping because data is empty");
      return false;
    }
    if (HasInboundConvo(remote))
    {
      // inbound conversation: bound per-remote bulk buffering while preserving ACK headroom
      log::trace(logcat, "Have inbound convo");
      auto& pending = m_state->m_PendingTraffic[remote];
      const bool isAck = net::IsSmallTCPControlPacket(data);
      const size_t limit = isAck ? (MaxPendingDataPacketsPerRemote + MaxPendingAckPacketsPerRemote)
                                 : MaxPendingDataPacketsPerRemote;
      if (pending.size() >= limit)
      {
        ++m_PendingTrafficDrops;
        TriggerTrafficFlush();
        return false;
      }
      pending.emplace_back(std::move(data), t);
      TriggerTrafficFlush();
      return true;
    }

    if (not WantsOutboundSession(remote))
    {
      log::warning(
          logcat,
          "{} SendToOrQueue on outbound session we did not mark as outbound (remote={})",
          Name(),
          remote);
      return false;
    }

    // Failed to find a suitable inbound convo, look for outbound
    log::trace(logcat, "Not an inbound convo");
    auto& sessions = m_state->m_RemoteSessions;
    auto range = sessions.equal_range(remote);
    for (auto itr = range.first; itr != range.second; ++itr)
    {
      if (itr->second->ReadyToSend())
      {
        log::trace(logcat, "Found an outbound session to use to reach {}", remote);
        itr->second->SendPacketToRemote(std::move(data), t);
        return true;
      }
    }
    log::trace(logcat, "Making an outbound session and queuing the data");
    // add pending traffic (bounded so slow session establishment cannot grow unbounded)
    auto& pending = m_state->m_PendingTraffic[remote];
    const bool isAck = net::IsSmallTCPControlPacket(data);
    const size_t limit = isAck ? (MaxPendingDataPacketsPerRemote + MaxPendingAckPacketsPerRemote)
                               : MaxPendingDataPacketsPerRemote;
    if (pending.size() >= limit)
    {
      ++m_PendingTrafficDrops;
      return false;
    }
    pending.emplace_back(std::move(data), t);
    if ((m_Actor.on_actor() or m_Actor.running())
        and m_PendingOutboundFlushes.insert(remote).second)
    {
      struct OutboundFlushGuard
      {
        std::weak_ptr<path::PathSet> weak;
        Endpoint* ep;
        Address addr;

        OutboundFlushGuard(std::weak_ptr<path::PathSet> w, Endpoint* e, Address a) noexcept
            : weak{std::move(w)}, ep{e}, addr{a}
        {}

        OutboundFlushGuard(const OutboundFlushGuard&) = delete;
        OutboundFlushGuard&
        operator=(const OutboundFlushGuard&) = delete;

        ~OutboundFlushGuard()
        {
          auto keepalive = weak.lock();
          if (not keepalive)
            return;
          if (ep->m_Actor.on_actor())
            ep->m_PendingOutboundFlushes.erase(addr);
          else if (ep->m_Actor.running())
          {
            ep->m_Actor.dispatch([w = weak, e = ep, a = addr]() {
              if (auto k = w.lock())
                e->m_PendingOutboundFlushes.erase(a);
            });
          }
        }
      };
      auto guard = std::make_shared<OutboundFlushGuard>(GetWeak(), this, remote);
      m_Actor.dispatch(
          [weak = GetWeak(), this, remote, g = std::move(guard)]() mutable -> runtime::Task<void> {
            (void)g;
            auto keepalive = weak.lock();
            if (not keepalive)
              co_return;
            co_await FlushPendingTrafficForService(remote);
          });
    }
    return true;
  }

  bool
  Endpoint::SendToOrQueue(
      const std::variant<Address, RouterID>& addr, std::span<const byte_t> data, ProtocolType t)
  {
    return var::visit([&](auto& addr) { return SendToOrQueue(addr, data, t); }, addr);
  }

  bool
  Endpoint::SendToOrQueue(
      const std::variant<Address, RouterID>& addr, std::vector<byte_t>&& data, ProtocolType t)
  {
    return var::visit([&](auto& addr) { return SendToOrQueue(addr, std::move(data), t); }, addr);
  }

  bool
  Endpoint::HasConvoTag(const ConvoTag& t) const
  {
    return Sessions().find(t) != Sessions().end();
  }

  std::optional<uint64_t>
  Endpoint::GetSeqNoForConvo(const ConvoTag& tag)
  {
    auto itr = Sessions().find(tag);
    if (itr == Sessions().end())
      return std::nullopt;
    return itr->second.seqno++;
  }

  bool
  Endpoint::ShouldBuildMore(llarp_time_t now) const
  {
    if (BuildCooldownHit(now))
      return false;
    const auto requiredPaths = std::max(numDesiredPaths, path::min_intro_paths);
    if (NumInStatus(path::ePathBuilding, path::ePathRoleIntro) >= requiredPaths)
      return false;
    return NumPathsExistingAt(
               now + (path::default_lifetime - path::intro_path_spread), path::ePathRoleIntro)
        < requiredPaths;
  }

  path::PathRole
  Endpoint::GetRoles() const
  {
    return path::ePathRoleIntro;
  }

  AbstractRouter*
  Endpoint::Router()
  {
    return m_state->m_Router;
  }

  const EventLoop_ptr&
  Endpoint::Loop()
  {
    return Router()->loop();
  }

  void
  Endpoint::BlacklistSNode(const RouterID snode)
  {
    m_state->m_SnodeBlacklist.insert(snode);
  }

  const std::set<RouterID>&
  Endpoint::SnodeBlacklist() const
  {
    return m_state->m_SnodeBlacklist;
  }

  const IntroSet&
  Endpoint::introSet() const
  {
    return m_state->m_IntroSet;
  }

  IntroSet&
  Endpoint::introSet()
  {
    return m_state->m_IntroSet;
  }

  const ConvoMap&
  Endpoint::Sessions() const
  {
    return m_state->m_Sessions;
  }

  ConvoMap&
  Endpoint::Sessions()
  {
    return m_state->m_Sessions;
  }

  void
  Endpoint::SetAuthInfoForEndpoint(Address addr, AuthInfo info)
  {
    if (info.token.empty())
    {
      m_RemoteAuthInfos.erase(addr);
      return;
    }
    m_RemoteAuthInfos[addr] = std::move(info);
  }

  void
  Endpoint::MapExitRange(IPRange range, Address exit)
  {
    if (not exit.IsZero())
      log::info(logcat, "{} map {} to exit at {}", Name(), range, exit);
    m_ExitMap.Insert(range, exit);
  }
  bool
  Endpoint::HasFlowToService(Address addr) const
  {
    return HasOutboundConvo(addr) or HasInboundConvo(addr);
  }

  void
  Endpoint::UnmapExitRange(IPRange range)
  {
    // unmap all ranges that fit in the range we gave
    m_ExitMap.RemoveIf([&](const auto& item) -> bool {
      if (not range.Contains(item.first))
        return false;
      log::info(logcat, "{} unmap {} exit range mapping", Name(), item.first);
      return true;
    });

    if (m_ExitMap.Empty())
    {
      auto& logicActor = m_router->logicActor();
      logicActor.dispatch([poker = m_router->routePoker()] { return poker->Down(); });
    }
  }

  void
  Endpoint::UnmapRangeByExit(IPRange range, std::string exit)
  {
    // unmap all ranges that match the given exit when hot swapping
    m_ExitMap.RemoveIf([&](const auto& item) -> bool {
      if ((range.Contains(item.first)) and (item.second.ToString() == exit))
      {
        log::info(logcat, "{} unmap {} range mapping to exit node {}", Name(), item.first, exit);
        return true;
      }
      return false;
    });

    if (m_ExitMap.Empty())
    {
      auto& logicActor = m_router->logicActor();
      logicActor.dispatch([poker = m_router->routePoker()] { return poker->Down(); });
    }
  }

  std::optional<AuthInfo>
  Endpoint::MaybeGetAuthInfoForEndpoint(Address remote)
  {
    const auto itr = m_RemoteAuthInfos.find(remote);
    if (itr == m_RemoteAuthInfos.end())
      return std::nullopt;
    return itr->second;
  }

  void
  Endpoint::Thaw()
  {}

}  // namespace llarp::service
