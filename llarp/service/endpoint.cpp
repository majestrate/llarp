#include <llarp/util/alloc.h>
#include <llarp/config/config.hpp>
#include <llarp/config/key_manager.hpp>
#include <llarp/exit/session.hpp>
#include <llarp/service/endpoint.hpp>
#include <llarp/service/endpoint_auth.hpp>
#include <llarp/service/endpoint_crypto.hpp>
#include <llarp/service/endpoint_exit.hpp>
#include <llarp/service/endpoint_intro_lookup.hpp>
#include <llarp/service/endpoint_introset.hpp>
#include <llarp/service/endpoint_lns.hpp>
#include <llarp/service/endpoint_path_builder.hpp>
#include <llarp/service/endpoint_router_lookup.hpp>
#include <llarp/service/endpoint_rx.hpp>
#include <llarp/service/endpoint_sessions.hpp>
#include <llarp/service/endpoint_tx.hpp>
#include <llarp/service/identity.hpp>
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
#include <llarp/runtime/gather.hpp>
#include <llarp/runtime/completion_promise.hpp>
#include <llarp/util/splitmix64.hpp>
#include <llarp/routing/dht_message.hpp>
#include <llarp/routing/path_transfer_message.hpp>
#include <llarp/path/pathset.hpp>
#include <llarp/util/fair_queue.hpp>
#include <llarp/util/logging.hpp>
#include <llarp/util/str.hpp>
#include <llarp/util/buffer.hpp>
#include <llarp/link/link_manager.hpp>
#include <llarp/util/priority_queue.hpp>
#include <llarp/vpn/i_packet_sink.hpp>

#include <memory>
#include <optional>
#include <ranges>
#include <span>
#include <type_traits>
#include <unordered_set>
#include <utility>
#include <variant>
#include <algorithm>

namespace llarp::service
{
  static auto logcat = log::Cat("endpoint");

  struct Endpoint::Impl
  {
    EndpointRX m_RX;
    EndpointTX m_TX;
    AbstractRouter& m_router;
    CryptoPipeline m_Crypto;
    IDataHandler* m_DataHandler = nullptr;
    Identity m_Identity;
    AuthManager m_Auth;
    ExitMapper m_Exit;
    IntroSetManager m_IntroSet;
    SessionTable m_Sessions;
    LNSResolver m_LNS;
    RouterLookupState m_RouterLookups;
    IntroLookupState m_IntroLookups;
    std::string m_Keyfile;
    std::string m_Name{"endpoint"};
    std::shared_ptr<bool> m_Alive{std::make_shared<bool>(true)};
    OverheadStats m_Overhead{};
    std::atomic<bool> m_PumpFlushScheduled{false};
    std::atomic<bool> m_PumpFlushDirty{false};
    EndpointPathBuilder m_Paths;
    mutable runtime::Actor m_Actor;

    Impl(Endpoint& owner, AbstractRouter& r)
        : m_router{r}
        , m_Paths{
              &r,
              m_Actor,
              3,
              path::default_len,
              EndpointPathBuilder::Hooks{
                  .name = [&owner]() { return owner.Name(); },
                  .shouldBundleRC = [&owner]() { return owner.ShouldBundleRC(); },
                  .snodeBlacklist = [&owner]() { return owner.SnodeBlacklist(); },
                  .onIntroPathDied =
                      [&owner, this]() {
                        m_Actor.dispatch([weak = owner.GetWeak(), this]() -> runtime::Task<void> {
                          if (auto k = weak.lock())
                            co_await m_Paths.RebuildIntroPaths(1);
                        });
                        owner.RegenAndPublishIntroSet();
                      },
                  .shouldPublishDescriptors =
                      [&owner](llarp_time_t now) { return owner.ShouldPublishDescriptors(now); },
                  .publishIntroSet =
                      [&owner](const EncryptedIntroSet& introset, AbstractRouter* router) {
                        return owner.PublishIntroSet(introset, router);
                      },
                  .blacklistSNode =
                      [&owner](const RouterID& snode) { owner.BlacklistSNode(snode); },
                  .onGotIntro =
                      [&owner](std::shared_ptr<const dht::GotIntroMessage> msg) {
                        return owner.HandleGotIntroMessage(std::move(msg));
                      },
                  .onGotRouter =
                      [&owner](std::shared_ptr<const dht::GotRouterMessage> msg) {
                        return owner.HandleGotRouterMessage(std::move(msg));
                      },
                  .onGotName =
                      [&owner](std::shared_ptr<const dht::GotNameMessage> msg) {
                        return owner.HandleGotNameMessage(std::move(msg));
                      },
                  .onHSFrame =
                      [&owner](path::Path_ptr p, ProtocolFrame&& frame) {
                        return owner.HandlePathHiddenServiceFrame(std::move(p), std::move(frame));
                      },
                  .onHSFrameFast =
                      [&owner](path::Path_ptr p, ProtocolFrame&& frame) {
                        return owner.HandlePathHiddenServiceFrameFast(
                            std::move(p), std::move(frame));
                      },
                  .onSendPacketToRemote = [&owner](
                                              std::span<const byte_t> pkt,
                                              ProtocolType t) { owner.SendPacketToRemote(pkt, t); },
                  .getSelf = [&owner]() { return owner.GetSelf(); },
                  .getWeak = [&owner]() { return owner.GetWeak(); },
              }}
    {}
  };

  Endpoint::Endpoint(AbstractRouter* r, Context* parent)
      : context{parent}, m_Impl{std::make_shared<Impl>(*this, *r)}
  {}

  EndpointPathBuilder&
  Endpoint::Paths()
  {
    return m_Impl->m_Paths;
  }

  const EndpointPathBuilder&
  Endpoint::Paths() const
  {
    return m_Impl->m_Paths;
  }

  path::PathSet_ptr
  Endpoint::GetSelf()
  {
    auto owner = GetOwnerSelf();
    if (not owner)
      return nullptr;
    return std::shared_ptr<path::PathSet>{std::move(owner), &m_Impl->m_Paths};
  }

  AuthManager&
  Endpoint::Auth()
  {
    return m_Impl->m_Auth;
  }

  ExitMapper&
  Endpoint::Exit()
  {
    return m_Impl->m_Exit;
  }

  const ExitMapper&
  Endpoint::Exit() const
  {
    return m_Impl->m_Exit;
  }

  IntroSetManager&
  Endpoint::IntroSetState()
  {
    return m_Impl->m_IntroSet;
  }

  SessionTable&
  Endpoint::SessionState()
  {
    return m_Impl->m_Sessions;
  }

  const SessionTable&
  Endpoint::SessionState() const
  {
    return m_Impl->m_Sessions;
  }

  bool
  Endpoint::BaseConfigure(const NetworkConfig& conf, const DnsConfig& dnsConf)
  {
    return Endpoint::Configure(conf, dnsConf);
  }

  bool
  Endpoint::BaseStart()
  {
    return Endpoint::Start();
  }

  bool
  Endpoint::BaseStop()
  {
    return Endpoint::Stop();
  }

  runtime::Task<void>
  Endpoint::BaseTick(llarp_time_t now)
  {
    return Endpoint::Tick(now);
  }

  runtime::Task<void>
  Endpoint::BasePump(llarp_time_t now)
  {
    return Endpoint::Pump(now);
  }

  void
  Endpoint::BaseResetInternalState()
  {
    Endpoint::ResetInternalState();
  }

  std::unordered_map<std::string, std::string>
  Endpoint::BaseNotifyParams() const
  {
    return Endpoint::NotifyParams();
  }

  llarp_time_t
  Endpoint::BasePathAlignmentTimeout() const
  {
    return Endpoint::PathAlignmentTimeout();
  }

  std::weak_ptr<path::PathSet>
  Endpoint::GetWeak()
  {
    return std::weak_ptr<path::PathSet>{GetSelf()};
  }

  bool
  Endpoint::ShouldRemove() const
  {
    return m_Impl->m_Paths.ShouldRemove();
  }

  llarp_time_t
  Endpoint::Now() const
  {
    return m_Impl->m_Paths.Now();
  }

  size_t
  Endpoint::NextIntroSelectionIndex(const Address& addr, size_t count) const noexcept
  {
    return m_Impl->m_IntroSet.NextSelectionIndex(addr, count);
  }

  std::weak_ptr<bool>
  Endpoint::AliveToken() const
  {
    return m_Impl->m_Alive;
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
    return m_Impl->m_Identity;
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

  runtime::Actor&
  Endpoint::actor()
  {
    return m_Impl->m_Actor;
  }

  runtime::Actor*
  Endpoint::owningActor()
  {
    return &m_Impl->m_Actor;
  }

  void
  Endpoint::TriggerRecvFlush()
  {
    m_Impl->m_RX.TriggerRecvFlush(m_Impl->m_Actor, GetWeak(), [this]() { FlushRecvData(); });
  }

  void
  Endpoint::TriggerTrafficFlush()
  {
    m_Impl->m_TX.TriggerTrafficFlush(
        m_Impl->m_Actor, GetWeak(), [this]() { FlushPendingTraffic(); });
  }

  void
  Endpoint::TriggerPump()
  {
    TriggerPumpFlush();
  }

  void
  Endpoint::TriggerPumpFlush()
  {
    if (not m_Impl->m_Actor.running())
      return;
    m_Impl->m_PumpFlushDirty.store(true, std::memory_order_seq_cst);
    if (not m_Impl->m_PumpFlushScheduled.exchange(true, std::memory_order_seq_cst))
    {
      m_Impl->m_Actor.dispatch([weak = GetWeak(), self = this]() -> runtime::Task<void> {
        auto keepalive = weak.lock();
        if (not keepalive)
          co_return;
        if (not co_await self->m_Impl->m_Actor.defer())
        {
          self->m_Impl->m_PumpFlushScheduled.store(false, std::memory_order_seq_cst);
          co_return;
        }
        while (self->m_Impl->m_PumpFlushDirty.exchange(false, std::memory_order_seq_cst))
        {
          try
          {
            co_await self->Pump(self->Router()->Now());
            if (not co_await self->m_Impl->m_Actor.invoke([] { return true; }))
              break;
          }
          catch (const runtime::ActorNotRunning&)
          {
            break;
          }
        }
        self->m_Impl->m_PumpFlushScheduled.store(false, std::memory_order_seq_cst);
        if (self->m_Impl->m_PumpFlushDirty.load(std::memory_order_seq_cst)
            and self->m_Impl->m_Actor.running())
          self->TriggerPumpFlush();
      });
    }
  }

  bool
  Endpoint::Configure(const NetworkConfig& conf, [[maybe_unused]] const DnsConfig& dnsConf)
  {
    m_Impl->m_Paths.Configure(conf);

    m_Impl->m_Exit.enabled = conf.m_AllowExit;
    m_Impl->m_Exit.snodeBlacklist = conf.m_snodeBlacklist;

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
      m_Impl->m_LNS.startupMappings[name] = std::make_pair(range, auth);
    });

    for (const auto& record : conf.m_SRVRecords)
      m_Impl->m_IntroSet.introSet.SRVs.push_back(record.toTuple());

    if (conf.m_keyfile.has_value())
      m_Impl->m_Keyfile = conf.m_keyfile->string();

    return true;
  }

  void
  Endpoint::RegenAndPublishIntroSet()
  {
    const auto now = llarp::time_now_ms();
    std::set<Introduction, CompareIntroTimestamp> intros;
    if (const auto maybe = m_Impl->m_Paths.GetCurrentIntroductionsWithFilter(
            [now](const service::Introduction& intro) -> bool {
              return not intro.ExpiresSoon(now, path::intro_stale_threshold);
            }))
    {
      intros.insert(maybe->begin(), maybe->end());
    }
    else
    {
      if (m_Impl->m_IntroSet.lastPublish != 0s)
        log::warning(
            logcat,
            "could not publish descriptors for endpoint {} because we couldn't get enough valid "
            "introductions",
            Name());
      else
        log::debug(
            logcat,
            "skipping initial descriptor publish for endpoint {} (no valid introductions yet)",
            Name());
      m_Impl->m_Actor.dispatch([weak = GetWeak(), self = this]() -> runtime::Task<void> {
        if (auto k = weak.lock())
          co_await self->m_Impl->m_Paths.BuildOne(self->m_Impl->m_Paths.GetRoles());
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
      if (m_Impl->m_Exit.enabled)
      {
        introSet().supportedProtocols.push_back(ProtocolType::Exit);
        introSet().exitTrafficPolicy = GetExitPolicy();
        introSet().ownedRanges = GetOwnedRanges();
      }
    }

    introSet().intros.clear();
    for (auto& intro : intros)
    {
      if (introSet().intros.size() < m_Impl->m_Paths.numDesiredPaths)
        introSet().intros.emplace_back(std::move(intro));
    }
    if (introSet().intros.empty())
    {
      if (m_Impl->m_IntroSet.lastPublish != 0s)
        log::warning(logcat, "not enough intros to publish introset for {}", Name());
      else
        log::debug(logcat, "not enough intros yet for initial introset publish on {}", Name());
      if (ShouldBuildMore(now))
      {
        m_Impl->m_Actor.dispatch([weak = GetWeak(), self = this]() -> runtime::Task<void> {
          if (auto k = weak.lock())
            co_await self->m_Impl->m_Paths.RebuildIntroPaths(1);
        });
      }
      return;
    }
    auto maybe = m_Impl->m_Identity.EncryptAndSignIntroSet(introSet(), now);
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
      log::debug(logcat, "failed to publish intro set for endpoint {}", Name());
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

  std::optional<std::variant<Address, RouterID>>
  Endpoint::GetEndpointWithConvoTag(ConvoTag tag) const
  {
    return m_Impl->m_Sessions.GetEndpointWithConvoTag(tag);
  }

  runtime::Task<std::pair<bool, std::string>>
  Endpoint::map_exit(std::string name, std::string token, std::vector<IPRange> ranges)
  {
    auto self = GetSelf();
    if (ranges.empty())
      co_return {false, "no ranges provided"};

    auto maybe_addr = co_await m_Impl->m_Actor.invoke(
        [this, &name]() -> runtime::Task<std::optional<std::variant<Address, RouterID>>> {
          co_return co_await LookupNameAsync(name);
        });
    if (not maybe_addr)
      co_return {false, fmt::format("exit not found: {}", name)};

    if (auto* addr_ptr = std::get_if<Address>(&*maybe_addr))
    {
      Address addr{*addr_ptr};

      auto* ctx = co_await m_Impl->m_Actor.invoke(
          [this, &addr, &token]() -> runtime::Task<OutboundContext*> {
            SetAuthInfoForEndpoint(addr, AuthInfo{token});
            MarkAddressOutbound(addr);
            co_return co_await EnsurePathToService(addr, PathAlignmentTimeout());
          });

      if (ctx == nullptr)
        co_return {false, fmt::format("could not establish flow to {}", name)};

      auto maybe_result =
          co_await m_Impl->m_Actor.invoke([ctx]() -> runtime::Task<std::optional<AuthResult>> {
            co_return co_await ctx->AsyncSendAuth();
          });
      if (not maybe_result)
        co_return {false, "endpoint stopping"};
      auto& result = *maybe_result;

      if (result.code != AuthResultCode::eAuthAccepted)
        co_return {false, std::move(result.reason)};

      bool mapped = false;
      co_await m_Impl->m_Actor.invoke([this, &ranges, &addr, &mapped]() -> runtime::Task<void> {
        for (const auto& range : ranges)
          MapExitRange(range, addr);

        if (auto poker = m_Impl->m_router.routePoker())
          co_await poker->Up();
        mapped = true;
      });
      if (not mapped)
        co_return {false, "endpoint stopping"};
      co_return {true, std::move(result.reason)};
    }

    co_return {false, "exit via snode not supported"};
  }

  runtime::Task<std::vector<dns::SRVData>>
  Endpoint::LookupServiceAsync(std::string name, std::string service)
  {
    auto self = GetSelf();
    auto maybe_addr = co_await m_Impl->m_Actor.invoke(
        [this, &name]() -> runtime::Task<std::optional<std::variant<Address, RouterID>>> {
          co_return co_await LookupNameAsync(name);
        });
    if (not maybe_addr)
      co_return {};

    auto maybe_tag = co_await m_Impl->m_Actor.invoke(
        [this, &maybe_addr]() -> runtime::Task<std::optional<ConvoTag>> {
          co_return co_await EnsurePathTo(*maybe_addr, PathAlignmentTimeout());
        });
    if (not maybe_tag)
      co_return {};

    co_return co_await m_Impl->m_Actor.invoke(
        [this, &maybe_addr, &service]() -> runtime::Task<std::vector<dns::SRVData>> {
          if (auto* addr = std::get_if<Address>(&*maybe_addr))
          {
            const auto& container = m_Impl->m_Sessions.remoteSessions;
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
        });
  }

  runtime::Task<void>
  Endpoint::ResolveStartupLNSMapping(
      std::string name, std::pair<std::optional<IPRange>, std::optional<AuthInfo>> info)
  {
    auto self = GetSelf();
    auto maybe_addr = co_await LookupNameAsync(name);
    co_await m_Impl->m_Actor.invoke([this, &maybe_addr, &info, &name]() {
      if (maybe_addr.has_value())
      {
        const auto& maybe_range = info.first;
        const auto& maybe_auth = info.second;

        m_Impl->m_LNS.startupMappings.erase(name);
        if (auto* addr = std::get_if<service::Address>(&*maybe_addr))
        {
          if (maybe_range.has_value())
            m_Impl->m_Exit.exitMap.Insert(*maybe_range, *addr);
          if (maybe_auth.has_value())
            SetAuthInfoForEndpoint(*addr, *maybe_auth);
        }
      }
    });
  }

  runtime::Task<void>
  Endpoint::Tick(llarp_time_t)
  {
    auto self = GetSelf();
    co_await m_Impl->m_Actor.invoke([this]() -> runtime::Task<void> {
      const auto now = Now();
      co_await m_Impl->m_Paths.Tick(now);
      // publish descriptors
      if (ShouldPublishDescriptors(now))
      {
        RegenAndPublishIntroSet();
      }
      // decay introset lookup filter
      m_Impl->m_IntroLookups.Decay(now);
      // expire name cache
      m_Impl->m_LNS.Decay(now);
      // expire snode sessions
      co_await EndpointUtil::ExpireSNodeSessions(now, m_Impl->m_Sessions.snodeSessions);
      // expire pending tx
      m_Impl->m_IntroLookups.Expire(now);
      // expire pending router lookups
      m_Impl->m_RouterLookups.Expire(now);

      // deregister dead sessions
      EndpointUtil::DeregisterDeadSessions(now, m_Impl->m_Sessions.deadSessions);
      // tick remote sessions
      co_await EndpointUtil::TickRemoteSessions(
          now, m_Impl->m_Sessions.remoteSessions, m_Impl->m_Sessions.deadSessions, Sessions());
      // expire convotags
      EndpointUtil::ExpireConvoSessions(now, Sessions());
      m_Impl->m_Crypto.PruneKeys([this](const ConvoTag& t) { return Sessions().contains(t); });
      if (m_Impl->m_Crypto.HasStalledRecvGap())
        FlushOrderedRecv();
      if (m_Impl->m_Crypto.HasStalledSendGap())
        FlushOrderedSend();
      m_Impl->m_TX.LogDropStatsIfChanged(Name());

      if (m_Impl->m_Paths.NumInStatus(path::ePathEstablished, path::ePathRoleIntro) > 1)
      {
        for (const auto& item : m_Impl->m_LNS.startupMappings)
        {
          m_Impl->m_Actor.dispatch(
              [weak = GetWeak(), this, name = item.first, info = item.second]()
                  -> runtime::Task<void> {
                auto keepalive = weak.lock();
                if (not keepalive)
                  co_return;
                co_await ResolveStartupLNSMapping(name, info);
              });
        }
      }
      if (m_Impl->m_Overhead.ShouldReport())
      {
        m_Impl->m_Overhead.Report(Name());
        m_Impl->m_Overhead.Clear();
      }
    });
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
    EndpointUtil::StopRemoteSessions(m_Impl->m_Sessions.remoteSessions);
    // stop snode sessions
    log::debug(logcat, "Endpoint stopping snode sessions.");
    EndpointUtil::StopSnodeSessions(m_Impl->m_Sessions.snodeSessions);
    // cancel any pending lookup waiters so suspended coroutines do not leak
    m_Impl->m_RouterLookups.CancelAll();
    m_Impl->m_LNS.CancelAll();
    m_Impl->m_IntroLookups.Clear();
    log::debug(logcat, "Endpoint stopping its path builder.");
    return m_Impl->m_Paths.Stop();
  }

  bool
  Endpoint::Stop()
  {
    if (m_Impl->m_Actor.on_actor())
      return StopLocal();
    if (not m_Impl->m_Actor.running())
      return m_Impl->m_Actor.started() ? false : StopLocal();

    auto ftr = std::make_shared<runtime::CompletionFuture>();
    m_Impl->m_Actor.dispatch(
        [this, prom = runtime::CompletionPromise{ftr}]() mutable { prom.finish(StopLocal()); });
    const bool ok = ftr->wait();
    m_Impl->m_Actor.stop();
    return ok;
  }

  uint64_t
  Endpoint::GenTXID()
  {
    return m_Impl->m_IntroLookups.GenTXID();
  }

  std::string
  Endpoint::Name() const
  {
    return m_Impl->m_Name + ":" + m_Impl->m_Identity.pub.Name();
  }

  void
  Endpoint::PutLookup(IServiceLookup* lookup, uint64_t txid)
  {
    m_Impl->m_IntroLookups.PutLookup(lookup, txid);
  }

  bool
  Endpoint::HandleGotIntroMessage(dht::GotIntroMessage_constptr msg)
  {
    if (not m_Impl->m_Actor.on_actor())
    {
      m_Impl->m_Actor.dispatch([weak = GetWeak(), self = this, m = std::move(msg)] {
        if (auto keepalive = weak.lock())
          self->HandleGotIntroMessage(m);
      });
      return true;
    }
    return m_Impl->m_IntroLookups.HandleGotIntro(msg, Now(), Name());
  }

  bool
  Endpoint::HasInboundConvo(const Address& addr) const
  {
    return m_Impl->m_Sessions.HasInboundConvo(addr);
  }

  bool
  Endpoint::HasOutboundConvo(const Address& addr) const
  {
    return m_Impl->m_Sessions.HasOutboundConvo(addr);
  }

  bool
  Endpoint::BeginIntroAuth(const ConvoTag& tag)
  {
    return m_Impl->m_Sessions.BeginIntroAuth(tag);
  }

  void
  Endpoint::EndIntroAuth(const ConvoTag& tag)
  {
    m_Impl->m_Sessions.EndIntroAuth(tag);
  }

  bool
  Endpoint::InsertSessionIfAbsent(
      const ConvoTag& tag,
      const ServiceInfo& info,
      bool inbound,
      const Introduction& replyIntro,
      const SharedSecret& sharedKey)
  {
    return m_Impl->m_Sessions.InsertSessionIfAbsent(
        tag, info, inbound, replyIntro, sharedKey, Name());
  }

  void
  Endpoint::NotifyVerifiedInboundTraffic(const ConvoTag& tag, const Address& remote)
  {
    m_Impl->m_Sessions.NotifyVerifiedInboundTraffic(tag, remote, Now());
  }

  void
  Endpoint::PutSenderFor(const ConvoTag& tag, const ServiceInfo& info, bool inbound)
  {
    m_Impl->m_Sessions.PutSenderFor(tag, info, inbound, Name());
  }

  bool
  Endpoint::GetSenderFor(const ConvoTag& tag, ServiceInfo& si) const
  {
    return m_Impl->m_Sessions.GetSenderFor(tag, si);
  }

  void
  Endpoint::PutIntroFor(const ConvoTag& tag, const Introduction& intro)
  {
    m_Impl->m_Sessions.PutIntroFor(tag, intro);
  }

  bool
  Endpoint::GetIntroFor(const ConvoTag& tag, Introduction& intro) const
  {
    return m_Impl->m_Sessions.GetIntroFor(tag, intro);
  }

  void
  Endpoint::PutReplyIntroFor(const ConvoTag& tag, const Introduction& intro)
  {
    m_Impl->m_Sessions.PutReplyIntroFor(tag, intro);
  }

  bool
  Endpoint::GetReplyIntroFor(const ConvoTag& tag, Introduction& intro) const
  {
    return m_Impl->m_Sessions.GetReplyIntroFor(tag, intro);
  }

  bool
  Endpoint::GetConvoTagsForService(const Address& addr, std::set<ConvoTag>& tags) const
  {
    return m_Impl->m_Sessions.GetConvoTagsForService(addr, tags);
  }

  bool
  Endpoint::GetCachedSessionKeyFor(const ConvoTag& tag, SharedSecret& secret) const
  {
    return m_Impl->m_Sessions.GetCachedSessionKeyFor(tag, secret);
  }

  void
  Endpoint::PutCachedSessionKeyFor(const ConvoTag& tag, const SharedSecret& k)
  {
    m_Impl->m_Sessions.PutCachedSessionKeyFor(tag, k);
  }

  void
  Endpoint::ConvoTagTX(const ConvoTag& tag)
  {
    m_Impl->m_Sessions.ConvoTagTX(tag);
  }

  void
  Endpoint::ConvoTagRX(const ConvoTag& tag)
  {
    m_Impl->m_Sessions.ConvoTagRX(tag);
  }

  bool
  Endpoint::LoadKeyFile()
  {
    if (!m_Impl->m_Keyfile.empty())
    {
      m_Impl->m_Identity.EnsureKeys(m_Impl->m_Keyfile, Router()->keyManager()->needBackup());
    }
    else
    {
      m_Impl->m_Identity.RegenerateKeys();
    }
    return true;
  }

  bool
  Endpoint::Start()
  {
    m_Impl->m_Actor.start("llarp-endpoint");
    // how can I tell if a m_Impl->m_Identity isn't loaded?
    if (!m_Impl->m_DataHandler)
    {
      m_Impl->m_DataHandler = this;
    }
    return true;
  }

  Endpoint::~Endpoint()
  {
    m_Impl->m_Actor.stop();
    m_Impl->m_Alive.reset();
    m_Impl->m_RouterLookups.CancelAll();
    m_Impl->m_LNS.CancelAll();
    m_Impl->m_IntroLookups.Clear();
  }

  bool
  Endpoint::PublishIntroSet(const EncryptedIntroSet& introset, AbstractRouter* r)
  {
    const auto paths = GetManyPathsWithUniqueEndpoints(
        &m_Impl->m_Paths,
        llarp::dht::IntroSetRelayRedundancy,
        dht::Key_t{introset.derivedSigningKey.as_array()});

    if (paths.size() != llarp::dht::IntroSetRelayRedundancy)
    {
      if (m_Impl->m_IntroSet.lastPublish != 0s)
        log::warning(
            logcat,
            "Cannot publish intro set because we only have {} paths, but need {}",
            paths.size(),
            llarp::dht::IntroSetRelayRedundancy);
      else
        log::debug(
            logcat,
            "Deferring initial intro set publish: have {} paths, need {}",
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

    std::optional<routing::Message>
    BuildRequestMessage() override
    {
      routing::DHTMessage msg;
      msg.M.emplace_back(dht::PublishIntroMessage(m_IntroSet, txid, true, m_relayOrder));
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
    else if (m_Impl->m_Paths.NumInStatus(path::ePathEstablished, path::ePathRoleIntro) < 3)
    {
      if (introSet().HasExpiredIntros(now))
      {
        m_Impl->m_Actor.dispatch([weak = GetWeak(), self = this]() -> runtime::Task<void> {
          if (auto k = weak.lock())
            co_await self->m_Impl->m_Paths.RebuildIntroPaths(1);
        });
      }
    }
  }

  size_t
  Endpoint::UniqueEndpoints() const
  {
    return m_Impl->m_Sessions.UniqueEndpoints();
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
    m_Impl->m_IntroSet.RecordPublishAttempt(Now());
    m_Impl->m_Actor.dispatch(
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
    m_Impl->m_Paths.ResetInternalState();
    m_Impl->m_Sessions.ResetInternalState();
  }

  bool
  Endpoint::ShouldPublishDescriptors(llarp_time_t now) const
  {
    return m_Impl->m_IntroSet.ShouldPublish(
        now, m_Impl->m_Paths.NumInStatus(path::ePathBuilding, path::ePathRoleIntro) > 0);
  }

  void
  Endpoint::IntroSetPublished()
  {
    m_Impl->m_IntroSet.OnPublished(Now(), Name());
  }

  constexpr auto MaxOutboundContextPerRemote = 1;

  void
  Endpoint::PutNewOutboundContext(const service::IntroSet& introset, llarp_time_t)
  {
    const Address addr{introset.addressKeys.Addr()};

    auto& remoteSessions = m_Impl->m_Sessions.remoteSessions;

    if (remoteSessions.count(addr) < MaxOutboundContextPerRemote)
    {
      remoteSessions.emplace(addr, std::make_shared<OutboundContext>(introset, *this));
      log::info(logcat, "Created New outbound context for {}", addr.ToString());
    }
  }

  runtime::Task<void>
  Endpoint::HandleVerifyGotRouter(dht::GotRouterMessage_constptr msg, RouterID id, bool valid)
  {
    auto self = GetSelf();
    co_await m_Impl->m_Actor.invoke([this, &id, &valid, &msg]() {
      m_Impl->m_RouterLookups.ResolveVerified(id, msg->foundRCs, valid);
    });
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
        m_Impl->m_Actor.dispatch([weak = GetWeak(), this, rc, msg]() -> runtime::Task<void> {
          auto keepalive = weak.lock();
          if (not keepalive)
            co_return;
          co_await VerifyGotRouterAsync(rc, msg);
        });
      }
    }
    else
    {
      m_Impl->m_RouterLookups.ResolveEmptyByTxID(msg->txid);
    }
    return true;
  }

  struct LookupNameJob : public IServiceLookup
  {
    ShortHash namehash;

    LookupNameJob(Endpoint* parent, uint64_t id, std::string lnsName)
        : IServiceLookup(
              parent, parent->actor(), id, std::move(lnsName), 10s, std::optional<Address>{})
    {
      CryptoManager::instance()->shorthash(
          namehash,
          std::span<const byte_t>{reinterpret_cast<const byte_t*>(name.data()), name.size()});
    }

    std::optional<routing::Message>
    BuildRequestMessage() override
    {
      routing::DHTMessage msg;
      static_assert(dht::Key_t::SIZE == sizeof(namehash));
      msg.M.emplace_back(dht::FindNameMessage(dht::Key_t{}, dht::Key_t{namehash.data()}, txid));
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
  };

  bool
  Endpoint::HasExit() const
  {
    if (m_Impl->m_LNS.HasExitMapping())
      return true;

    return m_Impl->m_Exit.HasMappedExits();
  }

  bool
  Endpoint::ReadyToDoLookup(size_t num_paths) const
  {
    // Currently just checks the number of paths, but could do more checks in the future.
    return num_paths >= MIN_ENDPOINTS_FOR_LNS_LOOKUP;
  }

  namespace
  {
    runtime::Task<std::optional<Address>>
    RunLNSLookupOnPath(Endpoint* ep, std::string name, path::Path_ptr path)
    {
      log::info(logcat, "{} lookup {} from {}", ep->Name(), name, path->Endpoint());
      auto* job = new LookupNameJob{ep, ep->GenTXID(), std::move(name)};
      co_return co_await job->Run(std::move(path), ep->Router());
    }

    runtime::Task<std::optional<LNSLookupTracker::Addr_t>>
    PerformLNSLookup(
        Endpoint* ep, LNSResolver* lns, std::string name, std::vector<path::Path_ptr> chosen)
    {
      auto& actor = ep->actor();
      auto make_lookup = [ep, &name](path::Path_ptr path) {
        return RunLNSLookupOnPath(ep, name, std::move(path));
      };
      const auto responses =
          co_await runtime::gather(actor, chosen | std::views::transform(make_lookup));

      std::optional<LNSLookupTracker::Addr_t> result;
      std::unordered_set<LNSLookupTracker::Addr_t> unique;
      for (const auto& maybe : responses)
      {
        if (maybe)
          unique.insert(*maybe);
      }
      if (unique.size() == 1)
        result = *unique.begin();

      co_return co_await actor.invoke(
          [lns, &result, &name]() { return lns->HydrateCache(name, std::move(result)); });
    }

    runtime::Task<std::optional<LNSLookupTracker::Addr_t>>
    LookupNameOnActor(Endpoint* ep, LNSResolver* lns, const std::string& name)
    {
      if (const auto maybe = lns->GetCached(name); maybe.has_value())
        co_return maybe;

      log::info(logcat, "{} looking up LNS name: {}", ep->Name(), name);
      path::Path::UniqueEndpointSet_t paths;
      ep->Paths().ForEachPath([&paths](const path::Path_ptr& path) {
        if (path and path->IsReady() and path->SupportsAllRoles(path::ePathRoleIntro))
          paths.insert(path);
      });
      // not enough paths
      if (paths.size() < MIN_ENDPOINTS_FOR_LNS_LOOKUP)
      {
        log::warning(
            logcat,
            "{} not enough paths for lns lookup, have {} need {}",
            ep->Name(),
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

      co_return co_await lns->tracker.Lookup(
          name, PerformLNSLookup(ep, lns, name, std::move(chosenpaths)));
    }
  }  // namespace

  runtime::Task<std::optional<std::variant<Address, RouterID>>>
  Endpoint::LookupNameAsync(std::string name)
  {
    auto self = GetSelf();
    if (not NameIsValid(name))
      co_return ParseAddress(name);

    co_return co_await m_Impl->m_Actor.invoke(
        [this, &name]() { return LookupNameOnActor(this, &m_Impl->m_LNS, name); });
  }

  bool
  Endpoint::HandleGotNameMessage(std::shared_ptr<const dht::GotNameMessage> msg)
  {
    return m_Impl->m_IntroLookups.HandleGotName(msg);
  }

  void
  Endpoint::EnsureRouterIsKnown(const RouterID& router)
  {
    if (not router.IsValidIdentity())
      return;
    if (not m_Impl->m_RouterLookups.ShouldCheckKnown(router))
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
    if (not router.IsValidIdentity())
      co_return std::nullopt;

    path::Path_ptr path;
    uint64_t txid{};
    co_await m_Impl->m_Actor.invoke([this, &router, &path, &txid]() {
      if (m_Impl->m_RouterLookups.HasPending(router))
        return;
      path = m_Impl->m_Paths.GetEstablishedPathClosestTo(router);
      if (path)
        txid = GenTXID();
    });
    if (not path)
      co_return std::nullopt;

    routing::DHTMessage msg;
    msg.M.emplace_back(FindRouterMessage(txid, router));
    auto& pathActor = path->owningActor();
    const bool sent =
        co_await pathActor.invoke(m_Impl->m_Actor, [this, &msg, &path]() -> runtime::Task<bool> {
          msg.S = path->NextSeqNo();
          co_return co_await path->SendRoutingMessage(msg, Router());
        });
    if (not sent)
      co_return std::nullopt;

    co_return co_await m_Impl->m_Actor.invoke(
        [this, &router, &txid]() -> runtime::Task<std::optional<std::vector<RouterContact>>> {
          if (m_Impl->m_RouterLookups.HasPending(router))
            co_return std::nullopt;

          struct RouterLookupAwaiter
          {
            Endpoint* ep;
            RouterID router;
            uint64_t txid;
            RouterLookupResolver resolver{};

            bool
            await_ready() const noexcept
            {
              return false;
            }

            void
            await_suspend(std::coroutine_handle<> h)
            {
              resolver.handle = h;
              ep->m_Impl->m_RouterLookups.pendingRouters.emplace(
                  router,
                  RouterLookupJob{
                      txid,
                      ep->Now(),
                      router,
                      ep->m_Impl->m_router.nodedb(),
                      &ep->m_Impl->m_router.logicActor(),
                      &resolver});
            }

            std::optional<std::vector<RouterContact>>
            await_resume() noexcept
            {
              return std::move(resolver.status);
            }
          };

          co_return co_await RouterLookupAwaiter{.ep = this, .router = router, .txid = txid};
        });
  }

  runtime::Task<bool>
  Endpoint::HandlePathHiddenServiceFrame(path::Path_ptr p, service::ProtocolFrame&& msg)
  {
    m_Impl->m_Actor.dispatch(
        [self = GetSelf(), this, p = std::move(p), m = std::move(msg)]() mutable {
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
    if (not m_Impl->m_Actor.on_actor())
      return false;
    if (TryFastHiddenServiceFrame(p, msg))
      return true;
    m_Impl->m_Actor.dispatch(
        [self = GetSelf(), this, p = std::move(p), m = std::move(msg)]() mutable {
          return HandleHiddenServiceFrame(std::move(p), std::move(m));
        });
    return true;
  }

  thread::KeyedTicket
  Endpoint::AllocateRecvTicket(const ConvoTag& tag)
  {
    return m_Impl->m_Crypto.AllocateRecvTicket(tag);
  }

  void
  Endpoint::EnqueueOrderedRecv(
      const ConvoTag& tag,
      thread::KeyedTicket ticket,
      path::Path_ptr fromPath,
      PathID_t pathid,
      std::vector<std::shared_ptr<ProtocolMessage>> msgs)
  {
    m_Impl->m_Crypto.EnqueueRecv(
        tag,
        std::move(ticket),
        OrderedRecvBatch{
            .fromPath = std::move(fromPath), .pathid = pathid, .msgs = std::move(msgs)},
        [this]() { TriggerOrderedRecvFlush(); });
  }

  void
  Endpoint::DropOrderedRecv(const ConvoTag& tag, thread::KeyedTicket ticket)
  {
    m_Impl->m_Crypto.DropRecv(tag, ticket, [this]() { TriggerOrderedRecvFlush(); });
  }

  void
  Endpoint::TriggerOrderedRecvFlush()
  {
    m_Impl->m_Crypto.TriggerRecvFlush(
        m_Impl->m_Actor,
        GetWeak(),
        [this]() { return Loop(); },
        [this](OrderedRecvBatch&& batch) {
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
  }

  void
  Endpoint::FlushOrderedRecv()
  {
    m_Impl->m_Crypto.FlushRecv(
        m_Impl->m_Actor,
        [this]() -> std::shared_ptr<void> { return GetSelf(); },
        [this]() { return Loop(); },
        [this](OrderedRecvBatch&& batch) {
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
  }

  std::unordered_map<std::string, std::string>
  Endpoint::NotifyParams() const
  {
    return {{"LOKINET_ADDR", m_Impl->m_Identity.pub.Addr().ToString()}};
  }

  void
  Endpoint::FlushRecvData()
  {
    m_Impl->m_RX.FlushRecvData();
  }

  void
  Endpoint::QueueRecvData(RecvDataEvent ev)
  {
    m_Impl->m_RX.QueueRecvData(
        std::move(ev), m_Impl->m_Actor, GetWeak(), [this]() { FlushRecvData(); });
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

  EndpointBase::AddressVariant_t
  Endpoint::LocalAddress() const
  {
    return m_Impl->m_Identity.pub.Addr();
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
    for (const auto& item : m_Impl->m_Sessions.snodeSessions)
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
         && (m_Impl->m_Exit.enabled || m_Impl->m_Exit.ContainsExit(msg->sender.Addr())))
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
      if (m_Impl->m_Actor.on_actor() and m_Impl->m_RX.inboundTrafficQueue.empty())
      {
        if (HandleInboundPacket(msg->tag, std::move(msg->payload), msg->proto, msg->seqno))
          ConvoTagRX(msg->tag);
        else
          log::warning(logcat, "Failed to handle inbound message");
        return true;
      }
      m_Impl->m_RX.inboundTrafficQueue.tryPushBack(std::move(msg));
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
    return m_Impl->m_Auth.ProcessAuthMessage(std::move(msg), Router()->loop());
  }

  void
  Endpoint::SendAuthResult(path::Path_ptr path, PathID_t replyPath, ConvoTag tag, AuthResult result)
  {
    // not applicable because we are not an exit or don't have an endpoint auth policy
    if ((not m_Impl->m_Exit.enabled) or not m_Impl->m_Auth.HasPolicy())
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
      msg.proto = m_Impl->m_Auth.HasPolicy() ? ProtocolType::Auth : ProtocolType::Control;

      if (not GetReplyIntroFor(tag, msg.introReply))
      {
        log::error(logcat, "Failed to send auth reply: no reply intro");
        return;
      }
      msg.sender = m_Impl->m_Identity.pub;
      SharedSecret sessionKey{};
      if (not GetCachedSessionKeyFor(tag, sessionKey))
      {
        log::error(logcat, "failed to send auth reply: no cached session key");
        return;
      }
      if (not f.EncryptAndSign(msg, sessionKey, m_Impl->m_Identity))
      {
        log::error(logcat, "Failed to encrypt and sign auth reply");
        return;
      }
    }
    else
    {
      if (not f.Sign(m_Impl->m_Identity))
      {
        log::error(logcat, "failed to sign auth reply result");
        return;
      }
    }
    m_Impl->m_TX.sendQueue.tryPushBack(
        SendEvent_t{std::make_shared<routing::PathTransferMessage>(f, replyPath), std::move(path)});
  }

  void
  Endpoint::RemoveConvoTag(const ConvoTag& t)
  {
    m_Impl->m_Sessions.RemoveConvoTag(t);
    m_Impl->m_Crypto.EraseKey(t);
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
    if (not f.Sign(m_Impl->m_Identity))
    {
      log::error(logcat, "failed to sign reset convotag T={}", tag);
      return;
    }
    m_Impl->m_TX.sendQueue.tryPushBack(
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
    co_await m_Impl->m_Actor.invoke([this, &frame, &p]() -> runtime::Task<void> {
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
      if (not co_await frame.AsyncDecryptAndVerify(
              Router()->loop(), p, m_Impl->m_Identity, this, false))
      {
        if (not frame.T.IsZero() and not HasConvoTag(frame.T))
          SendResetConvoTag(frame.T, std::move(p), frame.F);
      }
    });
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
      auto& sessions = m_Impl->m_Sessions.remoteSessions;
      auto range = sessions.equal_range(addr);
      auto itr = range.first;
      while (itr != range.second)
      {
        itr->second->OnIntroSetUpdate(addr, introset, endpoint, timeLeft, relayOrder);
        ++itr;
      }
    }
    if (not introset or introset->IsExpired(now))
    {
      log::error(
          logcat,
          "{} failed to lookup {} from {} order={}",
          Name(),
          addr.ToString(),
          endpoint,
          relayOrder);

      const auto pendingForAddr = std::ranges::count_if(
          m_Impl->m_IntroLookups.pendingLookups,
          [addr](const auto& item) -> bool { return item.second->IsFor(addr); });

      // a sibling lookup may already have created a session; do not clear the
      // lookup filter while that handshake is still in progress.
      if (pendingForAddr == 0 and m_Impl->m_Sessions.remoteSessions.count(addr) == 0)
        m_Impl->m_IntroLookups.RemoveFilter(addr);
      return false;
    }
    // check for established outbound context

    if (m_Impl->m_Sessions.remoteSessions.count(addr) > 0)
      return true;

    PutNewOutboundContext(*introset, timeLeft);
    return true;
  }

  void
  Endpoint::MarkAddressOutbound(AddressVariant_t addr)
  {
    m_Impl->m_Sessions.MarkAddressOutbound(addr);
  }

  bool
  Endpoint::WantsOutboundSession(const Address& addr) const
  {
    return m_Impl->m_Sessions.WantsOutboundSession(addr);
  }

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
      bool ran = false;
      co_await m_Impl->m_Actor.invoke([this, &ran, &res, &found]() {
        ran = true;
        if (not res or not res->introset or res->introset->IsExpired(Now()))
          return;
        found.push_back(IntroSetLookup{std::move(*res->introset), res->endpoint, res->relayOrder});
      });
      if (not ran)
        co_return;
    }
  }

  runtime::Task<std::vector<IntroSetLookup>>
  Endpoint::SendIntrosetLookups(Address remote, llarp_time_t timeout)
  {
    auto self = GetSelf();
    std::vector<runtime::Task<void>> lookups;
    auto foundPtr = std::make_shared<std::vector<IntroSetLookup>>();
    bool inserted = false;
    co_await m_Impl->m_Actor.invoke([this, &remote, &lookups, &foundPtr, &inserted, &timeout]() {
      static constexpr size_t NumParallelLookups = 2;
      static constexpr size_t RequestsPerLookup = 2;

      const auto paths = GetManyPathsWithUniqueEndpoints(&m_Impl->m_Paths, NumParallelLookups);
      if (paths.empty())
        return;
      if (not m_Impl->m_IntroLookups.InsertFilter(remote))
        return;
      inserted = true;

      uint64_t order = 0;
      lookups.reserve(paths.size());
      for (const auto& path : paths)
      {
        const auto startOrder = order;
        order += RequestsPerLookup;
        lookups.push_back(
            CollectIntrosetLookupsOnPath(remote, path, startOrder, timeout, *foundPtr));
      }
    });
    if (not inserted)
      co_return {};
    try
    {
      co_await runtime::gather(m_Impl->m_Actor, std::move(lookups));
    }
    catch (const std::exception& e)
    {
      log::warning(
          logcat, "{} parallel introset lookup failed for {}: {}", Name(), remote, e.what());
    }
    co_await m_Impl->m_Actor.invoke([this, &foundPtr, &remote]() {
      if (foundPtr->empty())
        m_Impl->m_IntroLookups.RemoveFilter(remote);
    });
    co_return std::move(*foundPtr);
  }

  runtime::Task<OutboundContext*>
  Endpoint::EnsurePathToService(Address remote, llarp_time_t timeout)
  {
    auto self = GetSelf();
    co_return co_await m_Impl->m_Actor.invoke(
        [this, &remote, &timeout]() -> runtime::Task<OutboundContext*> {
          if (not WantsOutboundSession(remote))
            co_return nullptr;

          const auto deadline = Now() + timeout;

          auto readySession = [this, remote]() -> OutboundContext* {
            auto [first, last] = m_Impl->m_Sessions.remoteSessions.equal_range(remote);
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
              co_return ctx;

            const bool hasPending = std::ranges::any_of(
                m_Impl->m_IntroLookups.pendingLookups,
                [remote](const auto& item) { return item.second->IsFor(remote); });
            const bool hasSession = m_Impl->m_Sessions.remoteSessions.count(remote) > 0;
            if (not hasPending and not hasSession)
            {
              const auto remaining = deadline > Now() ? deadline - Now() : 0s;
              if (remaining > 0s)
              {
                auto introsets = co_await SendIntrosetLookups(remote, remaining);
                bool ran = false;
                co_await m_Impl->m_Actor.invoke([this, &ran, &introsets, &remote, &remaining]() {
                  ran = true;
                  for (auto& lookup : introsets)
                    OnLookup(
                        remote,
                        std::move(lookup.introset),
                        lookup.endpoint,
                        remaining,
                        lookup.relayOrder);
                });
                if (not ran)
                  co_return nullptr;
              }
            }

            if (Now() >= deadline)
              break;

            auto slice = deadline - Now();
            if (slice > IntrosetLookupCooldown)
              slice = IntrosetLookupCooldown;
            if (slice <= 0s)
              break;
            co_await Loop()->sleep(slice, m_Impl->m_Actor);
            if (not m_Impl->m_Actor.on_actor())
              co_return nullptr;
          }

          if (auto* ctx = readySession())
            co_return ctx;
          log::warning(logcat, "{} timed out ensuring path to {}", Name(), remote.ToString());
          co_return nullptr;
        });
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
    std::shared_ptr<exit::BaseSession> session;
    auto fast = co_await m_Impl->m_Actor.invoke(
        [this,
         &snode,
         &session]() -> std::optional<std::pair<std::shared_ptr<exit::BaseSession>, ConvoTag>> {
          auto& nodeSessions = m_Impl->m_Sessions.snodeSessions;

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
              SNodePacketSink(
                  Endpoint* ep, RouterID snode, net::ipv4addr_t src, net::ipv4addr_t dst)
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
                    auto itr = m_Endpoint->m_Impl->m_Sessions.snodeSessions.find(m_SNode);
                    if (itr == m_Endpoint->m_Impl->m_Sessions.snodeSessions.end())
                      co_return false;
                    if (const auto maybe = itr->second->CurrentPath())
                    {
                      if (not m_Endpoint->HandleInboundPacket(
                              ConvoTag{maybe->as_array()},
                              pkt.ConstBuffer(),
                              ProtocolType::TrafficV4,
                              0))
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

            auto new_session = std::make_shared<exit::SNodeSession>(
                snode,
                std::make_shared<SNodePacketSink>(this, snode, src, dst),
                Router(),
                1,
                m_Impl->m_Paths.numHops,
                false,
                this);
            m_Impl->m_Sessions.snodeSessions[snode] = new_session;
          }
          EnsureRouterIsKnown(snode);
          auto itr = nodeSessions.find(snode);
          if (itr == nodeSessions.end() or not itr->second)
            return std::pair<std::shared_ptr<exit::BaseSession>, ConvoTag>{nullptr, ConvoTag{}};

          session = itr->second;
          if (session->IsReady())
          {
            if (auto cur = session->CurrentPath())
              return std::pair<std::shared_ptr<exit::BaseSession>, ConvoTag>{
                  session, ConvoTag{cur->as_array()}};
            return std::pair<std::shared_ptr<exit::BaseSession>, ConvoTag>{nullptr, ConvoTag{}};
          }

          if (not session->BuildCooldownHit(Now()))
          {
            m_Impl->m_Actor.dispatch(
                [session]() -> runtime::Task<void> { co_await session->BuildOne(); });
          }
          return std::nullopt;
        });
    if (fast)
      co_return *fast;
    if (not session)
      co_return {nullptr, ConvoTag{}};

    auto ready = co_await session->WaitReady();
    co_return co_await m_Impl->m_Actor.invoke(
        [&ready]() -> std::pair<std::shared_ptr<exit::BaseSession>, ConvoTag> {
          if (ready)
          {
            if (auto cur = ready->CurrentPath())
              return {ready, ConvoTag{cur->as_array()}};
          }
          return {nullptr, ConvoTag{}};
        });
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
        if (*ptr == m_Impl->m_Identity.pub.Addr())
        {
          ConvoTagTX(tag);
          m_Impl->m_router.TriggerPump();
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
        if (*ptr == m_Impl->m_Identity.pub.Addr())
        {
          ConvoTagTX(tag);
          m_Impl->m_router.TriggerPump();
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
    co_await m_Impl->m_Actor.invoke([this, &s, &pkt, &t]() {
      if (s)
      {
        s->SendPacketToRemote(pkt->ConstBuffer(), t);
        Router()->TriggerPump();
      }
    });
  }

  bool
  Endpoint::SendToOrQueue(const RouterID& addr, std::span<const byte_t> buf, ProtocolType t)
  {
    log::trace(logcat, "SendToOrQueue: sending to snode {}", addr);
    auto pkt = std::make_shared<net::IPPacket>();
    if (!pkt->Load(buf))
      return false;
    m_Impl->m_Actor.dispatch(
        [weak = GetWeak(), this, addr, pkt = std::move(pkt), t]() mutable -> runtime::Task<void> {
          auto keepalive = weak.lock();
          if (not keepalive)
            co_return;
          co_await SendToSNodeAsync(addr, std::move(pkt), t);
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
    m_Impl->m_Actor.dispatch(
        [weak = GetWeak(), this, addr, pkt = std::move(pkt), t]() mutable -> runtime::Task<void> {
          auto keepalive = weak.lock();
          if (not keepalive)
            co_return;
          co_await SendToSNodeAsync(addr, std::move(pkt), t);
        });
    return true;
  }

  runtime::Task<void>
  Endpoint::Pump(llarp_time_t now)
  {
    auto self = GetSelf();
    co_await m_Impl->m_Actor.invoke([this, &now]() -> runtime::Task<void> {
      m_Impl->m_RX.PumpInbound(
          Name(),
          [this](
              const ConvoTag& tag,
              std::vector<byte_t>&& payload,
              ProtocolType proto,
              uint64_t seqno) {
            return HandleInboundPacket(tag, std::move(payload), proto, seqno);
          },
          [this](const ConvoTag& tag) { ConvoTagRX(tag); });
      if (not co_await m_Impl->m_Sessions.PumpSessions(
              now, m_Impl->m_Actor, [this](const ConvoTag& tag) { RemoveConvoTag(tag); }))
        co_return;
      co_await m_Impl->m_TX.PumpSendQueue(
          m_Impl->m_Actor,
          Router(),
          [this](const routing::PathTransferMessage& msg) {
            m_Impl->m_Overhead.RecordOverhead(msg);
          },
          [this](const ConvoTag& tag) { ConvoTagTX(tag); });
    });
  }

  std::optional<ConvoTag>
  Endpoint::GetBestConvoTagFor(std::variant<Address, RouterID> remote) const
  {
    return m_Impl->m_Sessions.GetBestConvoTagFor(
        remote, m_Impl->m_Identity.pub.Addr(), [this](const RouterID& id) {
          return m_Impl->m_Paths.GetPathByRouter(id);
        });
  }

  std::optional<ConvoTag>
  Endpoint::GetBestInboundConvoTagFor(const Address& remote) const
  {
    return m_Impl->m_Sessions.GetBestInboundConvoTagFor(
        remote, m_Impl->m_Identity.pub.Addr(), [this](const RouterID& id) {
          return m_Impl->m_Paths.GetPathByRouter(id);
        });
  }

  runtime::Task<std::optional<ConvoTag>>
  Endpoint::EnsurePathTo(std::variant<Address, RouterID> addr, llarp_time_t timeout)
  {
    auto self = GetSelf();
    co_return co_await m_Impl->m_Actor.invoke(
        [this, &addr, &timeout]() -> runtime::Task<std::optional<ConvoTag>> {
          if (auto ptr = std::get_if<Address>(&addr))
          {
            if (*ptr == m_Impl->m_Identity.pub.Addr())
            {
              ConvoTag tag{};

              if (auto maybe = GetBestConvoTagFor(*ptr))
                tag = *maybe;
              else
                Randomize(tag);
              PutSenderFor(tag, m_Impl->m_Identity.pub, true);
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
            co_return co_await m_Impl->m_Actor.invoke([ctx]() -> std::optional<ConvoTag> {
              if (ctx)
                return ctx->currentConvoTag;
              return std::nullopt;
            });
          }
          if (auto ptr = std::get_if<RouterID>(&addr))
          {
            auto [session, tag] = co_await EnsurePathToSNode(*ptr);
            co_return co_await m_Impl->m_Actor.invoke(
                [&session, &tag]() -> std::optional<ConvoTag> {
                  if (session)
                    return tag;
                  return std::nullopt;
                });
          }
          co_return std::nullopt;
        });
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
    ready.reserve(m_Impl->m_TX.pendingTraffic.size());

    for (auto& [remote, pkts] : m_Impl->m_TX.pendingTraffic)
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
      p = m_Impl->m_Paths.GetPathByRouterForKey(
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
      m_Impl->m_TX.pendingTraffic.erase(addr);

    static constexpr size_t MaxChunkPayloadBytes = constants::service_proto_message_max_size - 256;
    static constexpr size_t MaxAckRawBytes = 192;

    auto dispatchNextChunk = [&](PendingRemote& item) -> bool {
      const bool canAck = not item.ackPending.empty() and m_Impl->m_Crypto.CanSendAck(item.tag);
      const bool canData = not item.dataPending.empty() and m_Impl->m_Crypto.CanSendData(item.tag);
      if (not canAck and not canData)
        return false;

      const bool useAck = canAck;
      auto& src = useAck ? item.ackPending : item.dataPending;
      auto& inFlight = m_Impl->m_Crypto.InFlightCount(item.tag, useAck);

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
        msg.sender = m_Impl->m_Identity.pub;
        msg.seqno = *maybeSeq;
        approx_bytes += step_bytes;
        src.pop_front();
      }
      if (chunk.empty())
        return false;

      ++inFlight;
      auto ticket = m_Impl->m_Crypto.AllocateSendTicket(item.tag, useAck);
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
      const bool moreAck = not item.ackPending.empty() and m_Impl->m_Crypto.CanSendAck(item.tag);
      const bool moreData = not item.dataPending.empty() and m_Impl->m_Crypto.CanSendData(item.tag);
      return moreAck or moreData;
    };

    util::DrainRoundRobinBuckets(
        ready,
        m_Impl->m_TX.pendingFlushCursor,
        [](const PendingRemote& a, const PendingRemote& b) { return a.tag < b.tag; },
        dispatchNextChunk);

    // Re-queue any overflow that hit the per-conversation in-flight cap, keeping ACKs ahead of
    // bulk data so return ACKs are never starved behind a single heavy sender.
    for (auto& item : ready)
    {
      if (item.ackPending.empty() and item.dataPending.empty())
        continue;
      auto& dst = m_Impl->m_TX.pendingTraffic[item.remote];
      for (auto& pkt : item.ackPending)
        dst.emplace_back(std::move(pkt));
      for (auto& pkt : item.dataPending)
        dst.emplace_back(std::move(pkt));
    }
  }

  void
  Endpoint::TriggerOrderedSendFlush()
  {
    auto* r = Router();
    m_Impl->m_Crypto.TriggerSendFlush(
        m_Impl->m_Actor,
        GetWeak(),
        [this]() { return Loop(); },
        [this, r](EncodedSendBatch&& batch) {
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
            if (&pathActor == &m_Impl->m_Actor)
            {
              if (ev.path->SubmitEncodedUpstream(
                      std::move(ev.payload), ev.nonce, r, priority, flowKey))
              {
                m_Impl->m_Overhead.RecordOverhead(overhead, total_size);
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
              m_Impl->m_Overhead.RecordOverhead(overhead, total_size);
              ConvoTagTX(tag);
            }
          }
        },
        [this]() {
          if (not m_Impl->m_TX.pendingTraffic.empty())
            TriggerTrafficFlush();
        });
  }

  void
  Endpoint::FlushOrderedSend()
  {
    auto* r = Router();
    m_Impl->m_Crypto.FlushSend(
        m_Impl->m_Actor,
        [this]() -> std::shared_ptr<void> { return GetSelf(); },
        [this]() { return Loop(); },
        [this, r](EncodedSendBatch&& batch) {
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
            if (&pathActor == &m_Impl->m_Actor)
            {
              if (ev.path->SubmitEncodedUpstream(
                      std::move(ev.payload), ev.nonce, r, priority, flowKey))
              {
                m_Impl->m_Overhead.RecordOverhead(overhead, total_size);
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
              m_Impl->m_Overhead.RecordOverhead(overhead, total_size);
              ConvoTagTX(tag);
            }
          }
        },
        [this]() {
          if (not m_Impl->m_TX.pendingTraffic.empty())
            TriggerTrafficFlush();
        });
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
      if (not transfer.T.EncryptAndSign(msgs, K, m_Impl->m_Identity))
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
    m_Impl->m_Crypto.CompleteSend(
        tag,
        std::move(ticket),
        EncodedSendBatch{.tag = tag, .events = std::move(events)},
        isAck,
        [this]() { TriggerOrderedSendFlush(); });
    (void)epRef;
  }

  runtime::Task<void>
  Endpoint::FlushPendingTrafficForService(Address remote)
  {
    auto self = GetSelf();
    auto* ctx = co_await EnsurePathToService(remote, PathAlignmentTimeout());
    co_await m_Impl->m_Actor.invoke([this, ctx, &remote]() {
      if (ctx)
      {
        if (auto itr = m_Impl->m_TX.pendingTraffic.find(remote);
            itr != m_Impl->m_TX.pendingTraffic.end())
        {
          for (auto& pending : itr->second)
            ctx->SendPacketToRemote(std::move(pending.payload), pending.protocol);
        }
      }
      else
      {
        log::warning(logcat, "no path made to {}", remote);
      }
      m_Impl->m_TX.pendingTraffic.erase(remote);
    });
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
      auto& pending = m_Impl->m_TX.pendingTraffic[remote];
      const bool isAck = net::IsSmallTCPControlPacket(data);
      const size_t limit = isAck
          ? (EndpointTX::MaxPendingDataPacketsPerRemote + EndpointTX::MaxPendingAckPacketsPerRemote)
          : EndpointTX::MaxPendingDataPacketsPerRemote;
      if (pending.size() >= limit)
      {
        ++m_Impl->m_TX.pendingTrafficDrops;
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
    auto& sessions = m_Impl->m_Sessions.remoteSessions;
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
    auto& pending = m_Impl->m_TX.pendingTraffic[remote];
    const bool isAck = net::IsSmallTCPControlPacket(data);
    const size_t limit = isAck
        ? (EndpointTX::MaxPendingDataPacketsPerRemote + EndpointTX::MaxPendingAckPacketsPerRemote)
        : EndpointTX::MaxPendingDataPacketsPerRemote;
    if (pending.size() >= limit)
    {
      ++m_Impl->m_TX.pendingTrafficDrops;
      return false;
    }
    pending.emplace_back(std::move(data), t);
    if ((m_Impl->m_Actor.on_actor() or m_Impl->m_Actor.running())
        and m_Impl->m_TX.pendingOutboundFlushes.insert(remote).second)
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
          if (ep->m_Impl->m_Actor.on_actor())
            ep->m_Impl->m_TX.pendingOutboundFlushes.erase(addr);
          else if (ep->m_Impl->m_Actor.running())
          {
            ep->m_Impl->m_Actor.dispatch([w = weak, e = ep, a = addr]() {
              if (auto k = w.lock())
                e->m_Impl->m_TX.pendingOutboundFlushes.erase(a);
            });
          }
        }
      };
      auto guard = std::make_shared<OutboundFlushGuard>(GetWeak(), this, remote);
      m_Impl->m_Actor.dispatch(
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
    return m_Impl->m_Sessions.HasConvoTag(t);
  }

  std::optional<uint64_t>
  Endpoint::GetSeqNoForConvo(const ConvoTag& tag)
  {
    return m_Impl->m_Sessions.GetSeqNoForConvo(tag);
  }

  bool
  Endpoint::ShouldBuildMore(llarp_time_t now) const
  {
    return m_Impl->m_Paths.ShouldBuildMore(now);
  }

  AbstractRouter*
  Endpoint::Router()
  {
    return &m_Impl->m_router;
  }

  const EventLoop_ptr&
  Endpoint::Loop()
  {
    return Router()->loop();
  }

  void
  Endpoint::BlacklistSNode(const RouterID snode)
  {
    m_Impl->m_Exit.BlacklistSNode(snode);
  }

  const std::set<RouterID>&
  Endpoint::SnodeBlacklist() const
  {
    return m_Impl->m_Exit.SnodeBlacklist();
  }

  const IntroSet&
  Endpoint::introSet() const
  {
    return m_Impl->m_IntroSet.introSet;
  }

  IntroSet&
  Endpoint::introSet()
  {
    return m_Impl->m_IntroSet.introSet;
  }

  const ConvoMap&
  Endpoint::Sessions() const
  {
    return m_Impl->m_Sessions.sessions;
  }

  ConvoMap&
  Endpoint::Sessions()
  {
    return m_Impl->m_Sessions.sessions;
  }

  void
  Endpoint::SetAuthInfoForEndpoint(Address addr, AuthInfo info)
  {
    m_Impl->m_Auth.SetAuthInfo(addr, std::move(info));
  }

  void
  Endpoint::MapExitRange(IPRange range, Address exit)
  {
    m_Impl->m_Exit.MapRange(range, exit, Name());
  }
  bool
  Endpoint::HasFlowToService(Address addr) const
  {
    return m_Impl->m_Sessions.HasFlowToService(addr);
  }

  std::optional<AuthInfo>
  Endpoint::MaybeGetAuthInfoForEndpoint(Address remote)
  {
    return m_Impl->m_Auth.MaybeGetAuthInfo(remote);
  }

  bool
  Endpoint::HasPendingOutboundFlush(const Address& remote) const
  {
    return m_Impl->m_TX.HasPendingOutboundFlush(remote);
  }

  void
  Endpoint::Thaw()
  {}

  void
  Endpoint::RecordOverhead(const routing::PathTransferMessage& msg)
  {
    m_Impl->m_Overhead.RecordOverhead(msg);
  }

  void
  Endpoint::RecordOverhead(size_t oh, size_t tot)
  {
    m_Impl->m_Overhead.RecordOverhead(oh, tot);
  }

  bool
  EndpointTestPeer::SendQueueEmpty(const Endpoint& ep)
  {
    return ep.m_Impl->m_TX.sendQueue.empty();
  }

  std::vector<SendEvent_t>
  EndpointTestPeer::DrainSendQueue(Endpoint& ep)
  {
    return ep.m_Impl->m_TX.sendQueue.drain();
  }

}  // namespace llarp::service
