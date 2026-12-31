#include <llarp/util/alloc.h>
#include <llarp/router/outbound_session_maker.hpp>

#include <llarp/router/abstractrouter.hpp>
#include <llarp/util/logging.hpp>
#include <llarp/link/server.hpp>
#include <llarp/router_contact.hpp>
#include <llarp/nodedb.hpp>
#include <llarp/router/i_rc_lookup_handler.hpp>
#include <llarp/link/i_link_manager.hpp>
#include <llarp/crypto/crypto.hpp>
#include <llarp/util/time.hpp>

#include <set>
#include <utility>
#include <vector>

namespace llarp
{
  static auto logcat = log::Cat("router");

  struct PendingSession
  {
    // TODO: add session establish status metadata, e.g. num retries

    const RouterContact rc;
    LinkLayer_ptr link;

    size_t attemptCount = 0;

    PendingSession(RouterContact _rc, LinkLayer_ptr _link)
        : rc(std::move(_rc)), link(std::move(_link))
    {}
  };

  bool
  OutboundSessionMaker::OnSessionEstablished(ILinkSession* session)
  {
    // TODO: do we want to keep it
    const RouterContact rc = session->GetRemoteRC();
    const auto router = RouterID(session->GetPubKey());
    const bool isOutbound = not session->IsInbound();
    const std::string remoteType = rc.IsPublicRouter() ? "router" : "client";
    log::info(
        logcat,
        "session with {} [{}] {}",
        remoteType,
        router,
        isOutbound ? "established" : "received");

    if (not _rcLookup->SessionIsAllowed(router))
    {
      m_Actor.dispatch(
          [this, router] { return FinalizeRequest(router, SessionResult::InvalidRouter); });
      return false;
    }

    if (isOutbound)
    {
      if (_worker)
        _worker->dispatch([this, rc] { return VerifyRC(rc); });
      return true;
    }
    return true;
  }

  void
  OutboundSessionMaker::OnConnectTimeout(ILinkSession* session)
  {
    const auto router = RouterID(session->GetPubKey());
    log::warning(
        logcat,
        "Session establish attempt to {} timed out. {}",
        router,
        session->GetRemoteEndpoint());
    m_Actor.dispatch([this, router] { return FinalizeRequest(router, SessionResult::Timeout); });
  }

  OutboundSessionMaker::~OutboundSessionMaker()
  {
    pendingSessions.clear();
    m_PendingLookups.resolve_all(SessionResult::NoLink);
  }

  runtime::Task<SessionResult>
  OutboundSessionMaker::CreateSessionTo(RouterID router)
  {
    if (not m_Actor.on_actor())
    {
      try
      {
        if (not co_await m_Actor.invoke([] { return true; }))
          co_return SessionResult::NoLink;
      }
      catch (const runtime::ActorNotRunning&)
      {
        co_return SessionResult::NoLink;
      }
    }
    co_return co_await m_PendingLookups.wait(
        router,
        [this, router]() {
          if (pendingSessions.emplace(router, nullptr).second)
            m_Actor.dispatch([this, router] { return StartSessionTo(router); });
        },
        SessionResult::Timeout);
  }

  void
  OutboundSessionMaker::MakeSessionTo(RouterID router)
  {
    m_Actor.dispatch(
        [this, router]() -> runtime::Task<void> { (void)co_await CreateSessionTo(router); });
  }

  runtime::Task<void>
  OutboundSessionMaker::StartSessionTo(RouterID router)
  {
    // short-circuit to success callback if we already have an outbound session
    // to the remote
    if (co_await _linkManager->HasOutboundSessionTo(router))
    {
      co_await FinalizeRequest(router, SessionResult::Establish);
      co_return;
    }
    if (not co_await m_Actor.invoke([&router] {
          log::debug(logcat, "Creating session establish attempt to {}.", router);
          return true;
        }))
      co_return;

    auto outcome = co_await _rcLookup->GetRC(router);
    co_await m_Actor.invoke(
        [this, &router, &outcome] { return OnRouterContactResult(router, outcome); });
  }

  runtime::Task<SessionResult>
  OutboundSessionMaker::CreateSessionTo(RouterContact rc)
  {
    if (not m_Actor.on_actor())
    {
      try
      {
        if (not co_await m_Actor.invoke([] { return true; }))
          co_return SessionResult::NoLink;
      }
      catch (const runtime::ActorNotRunning&)
      {
        co_return SessionResult::NoLink;
      }
    }
    const RouterID router{rc.pubkey};
    co_return co_await m_PendingLookups.wait(
        router,
        [this, router, contact = std::move(rc)]() mutable {
          if (pendingSessions.emplace(router, nullptr).second)
            m_Actor.dispatch([this, r = std::move(contact)]() mutable {
              return StartSessionToRC(std::move(r));
            });
        },
        SessionResult::Timeout);
  }

  runtime::Task<void>
  OutboundSessionMaker::StartSessionToRC(RouterContact rc)
  {
    const RouterID router{rc.pubkey};
    // short-circuit to success callback if we already have an outbound session
    // to the remote
    if (co_await _linkManager->HasOutboundSessionTo(router))
    {
      co_await FinalizeRequest(router, SessionResult::Establish);
      co_return;
    }
    co_await m_Actor.invoke(
        [this, &router, &rc] { return GotRouterContact(router, std::move(rc)); });
  }

  runtime::Task<bool>
  OutboundSessionMaker::HavePendingSessionTo(const RouterID& router) const
  {
    co_return co_await m_Actor.invoke(
        [this, &router] { return pendingSessions.find(router) != pendingSessions.end(); });
  }

  runtime::Task<void>
  OutboundSessionMaker::ConnectToRandomRouters(int numDesired)
  {
    int remainingDesired = numDesired;
    std::set<RouterID> exclude;
    bool client = false;
    if (not co_await m_Actor.invoke([this, &exclude, &client] {
          exclude.insert(us);
          client = _router and not _router->IsServiceNode();
          return true;
        }))
      co_return;
    do
    {
      auto filter = [this, exclude, client](const auto& rc) -> runtime::Task<bool> {
        if (exclude.count(rc.pubkey) != 0)
          co_return false;
        if (client and _router->IsBootstrapNode(rc.pubkey))
          co_return false;
        if (co_await _profiler->IsBadForConnect(rc.pubkey))
          co_return false;
        co_return true;
      };

      RouterContact other;
      if (const auto maybe = co_await _nodedb->GetRandom(filter))
      {
        other = *maybe;
      }
      else
        break;
      const auto allowed =
          co_await m_Actor.invoke([this, &exclude, &other]() -> std::optional<bool> {
            exclude.insert(other.pubkey);
            return _rcLookup->SessionIsAllowed(other.pubkey);
          });
      if (not allowed)
        co_return;
      if (not *allowed)
        continue;
      const bool has_session = co_await _linkManager->HasSessionTo(other.pubkey);
      if (not co_await m_Actor.invoke([this, &has_session, &other, &remainingDesired] {
            if (not(has_session or pendingSessions.find(other.pubkey) != pendingSessions.end()))
            {
              m_Actor.dispatch([this, rc = std::move(other)]() mutable -> runtime::Task<void> {
                (void)co_await CreateSessionTo(std::move(rc));
              });
              --remainingDesired;
            }
            return true;
          }))
        co_return;

    } while (remainingDesired > 0);

    // Clients never use bootstrap as a path edge; reconnect so exploration can run through it.
    if (client and remainingDesired > 0)
    {
      do
      {
        auto filter = [this, exclude](const auto& rc) -> runtime::Task<bool> {
          if (exclude.count(rc.pubkey) != 0)
            co_return false;
          co_return _router->IsBootstrapNode(rc.pubkey);
        };

        RouterContact other;
        if (const auto maybe = co_await _nodedb->GetRandom(filter))
        {
          other = *maybe;
        }
        else
          break;
        const auto allowed =
            co_await m_Actor.invoke([this, &exclude, &other]() -> std::optional<bool> {
              exclude.insert(other.pubkey);
              return _rcLookup->SessionIsAllowed(other.pubkey);
            });
        if (not allowed)
          co_return;
        if (not *allowed)
          continue;
        const bool has_session = co_await _linkManager->HasSessionTo(other.pubkey);
        if (not co_await m_Actor.invoke([this, &has_session, &other, &remainingDesired] {
              if (not(has_session or pendingSessions.find(other.pubkey) != pendingSessions.end()))
              {
                log::info(logcat, "returning to bootstrap node {}", RouterID{other.pubkey});
                m_Actor.dispatch([this, rc = std::move(other)]() mutable -> runtime::Task<void> {
                  (void)co_await CreateSessionTo(std::move(rc));
                });
                --remainingDesired;
              }
              return true;
            }))
          co_return;
      } while (remainingDesired > 0);
    }

    log::debug(
        logcat,
        "connecting to {} out of {} random routers",
        numDesired - remainingDesired,
        numDesired);
  }

  runtime::Task<void>
  OutboundSessionMaker::ConnectToAllRelays()
  {
    const auto maybeSelf =
        co_await m_Actor.invoke([this]() -> std::optional<RouterID> { return us; });
    if (not maybeSelf)
      co_return;

    std::vector<RouterContact> candidates;
    co_await _nodedb->VisitAll([&candidates, self = *maybeSelf](const RouterContact& rc) {
      if (RouterID{rc.pubkey} == self)
        return;
      if (not rc.IsPublicRouter())
        return;
      if (not rc.pubkey.IsValidIdentity())
        return;
      candidates.push_back(rc);
    });

    size_t started = 0;
    for (const auto& rc : candidates)
    {
      const RouterID router{rc.pubkey};
      const auto allowed = co_await m_Actor.invoke(
          [this, &router]() -> std::optional<bool> { return _rcLookup->SessionIsAllowed(router); });
      if (not allowed)
        co_return;
      if (not *allowed)
        continue;
      const bool badForConnect = _profiler and co_await _profiler->IsBadForConnect(router);
      if (badForConnect)
        continue;
      const auto hasSession =
          co_await m_Actor.invoke([this, &router]() -> runtime::Task<std::optional<bool>> {
            co_return co_await _linkManager->HasSessionTo(router);
          });
      if (not hasSession)
        co_return;
      if (*hasSession)
        continue;
      const bool ok = co_await m_Actor.invoke([this, &router, &started] {
        if (pendingSessions.find(router) == pendingSessions.end())
        {
          MakeSessionTo(router);
          ++started;
        }
        return true;
      });
      if (not ok)
        co_return;
    }

    if (started > 0)
    {
      log::debug(logcat, "attempting full mesh: connecting to {} known relays", started);
    }
  }

  OutboundSessionMaker::OutboundSessionMaker(runtime::Actor& actor)
      : m_Actor{actor}, _reachability{actor}
  {}

  runtime::Actor&
  OutboundSessionMaker::Actor() noexcept
  {
    return m_Actor;
  }

  const runtime::Actor&
  OutboundSessionMaker::Actor() const noexcept
  {
    return m_Actor;
  }

  runtime::Task<std::vector<RouterID>>
  OutboundSessionMaker::TakeExpiredUnreachable(llarp_time_t now)
  {
    co_return co_await _reachability.TakeExpired(now);
  }

  runtime::Task<void>
  OutboundSessionMaker::MarkReachable(const RouterID& router)
  {
    co_await _reachability.RecordSuccess(router);
  }

  void
  OutboundSessionMaker::Init(
      AbstractRouter* router,
      ILinkManager* linkManager,
      I_RCLookupHandler* rcLookup,
      Profiling* profiler,
      EventLoop_ptr loop,
      runtime::Actor& worker)
  {
    _router = router;
    _linkManager = linkManager;
    _rcLookup = rcLookup;
    _loop = std::move(loop);
    _nodedb = router->nodedb();
    _profiler = profiler;
    _worker = &worker;
  }

  runtime::Task<void>
  OutboundSessionMaker::DoEstablish(RouterID router)
  {
    LinkLayer_ptr link;
    RouterContact rc;
    auto lookup = [&]() -> bool {
      auto itr = pendingSessions.find(router);
      if (itr == pendingSessions.end() or not itr->second)
        return false;
      link = itr->second->link;
      rc = itr->second->rc;
      return true;
    };
    const bool found = co_await m_Actor.invoke(lookup);
    if (not found)
      co_return;

    if (not co_await link->TryEstablishTo(std::move(rc)))
    {
      co_await FinalizeRequest(router, SessionResult::EstablishFail);
    }
  }

  runtime::Task<void>
  OutboundSessionMaker::GotRouterContact(RouterID router, RouterContact rc)
  {
    enum class GotRCAction
    {
      StoppedOrMissing,
      NoLink,
      Ready,
    };
    auto prepare = [&]() -> GotRCAction {
      // in case other request found RC for this router after this request was
      // made
      auto itr = pendingSessions.find(router);
      if (itr == pendingSessions.end())
        return GotRCAction::StoppedOrMissing;

      LinkLayer_ptr link = _linkManager->GetCompatibleLink(rc);
      if (not link)
        return GotRCAction::NoLink;

      itr->second = std::make_shared<PendingSession>(rc, link);
      return GotRCAction::Ready;
    };
    const GotRCAction action = co_await m_Actor.invoke(prepare);
    if (action == GotRCAction::StoppedOrMissing)
      co_return;
    if (action == GotRCAction::NoLink)
    {
      co_await FinalizeRequest(router, SessionResult::NoLink);
      co_return;
    }

    if (co_await ShouldConnectTo(router))
    {
      co_await DoEstablish(router);
    }
    else
    {
      co_await FinalizeRequest(router, SessionResult::NoLink);
    }
  }

  runtime::Task<bool>
  OutboundSessionMaker::ShouldConnectTo(RouterID router) const
  {
    if (router == us or not _rcLookup->SessionIsAllowed(router))
      co_return false;
    if (co_await _profiler->IsBadForConnect(router))
      co_return false;
    if (co_await _linkManager->HasOutboundSessionTo(router))
      co_return false;
    if (_router->IsServiceNode())
      co_return true;

    auto countPending = [&]() -> std::optional<size_t> {
      if (pendingSessions.find(router) == pendingSessions.end())
        return pendingSessions.size();
      return size_t{0};
    };
    const auto numPending = co_await m_Actor.invoke(countPending);
    if (not numPending)
      co_return false;

    co_return (co_await _linkManager->NumberOfConnectedRouters()) + *numPending
        < maxConnectedRouters;
  }

  void
  OutboundSessionMaker::InvalidRouter(const RouterID& router)
  {
    m_Actor.dispatch(
        [this, router] { return FinalizeRequest(router, SessionResult::InvalidRouter); });
  }

  void
  OutboundSessionMaker::RouterNotFound(const RouterID& router)
  {
    m_Actor.dispatch(
        [this, router] { return FinalizeRequest(router, SessionResult::RouterNotFound); });
  }

  runtime::Task<void>
  OutboundSessionMaker::OnRouterContactResult(
      const RouterID& router, const RCRequestOutcome& outcome)
  {
    if (not co_await HavePendingSessionTo(router))
    {
      log::error(logcat, "no pending session to {}", router);
      co_return;
    }

    switch (outcome.result)
    {
      case RCRequestResult::Success:
        if (outcome.rc)
        {
          co_await GotRouterContact(router, *outcome.rc);
        }
        else
        {
          log::error(logcat, "RCRequestResult::Success but null rc given");
          InvalidRouter(router);
        }
        break;
      case RCRequestResult::InvalidRouter:
        InvalidRouter(router);
        break;
      case RCRequestResult::RouterNotFound:
      default:
        RouterNotFound(router);
        break;
    }
  }

  runtime::Task<void>
  OutboundSessionMaker::VerifyRC(RouterContact rc)
  {
    if (not co_await _rcLookup->CheckRC(rc))
    {
      co_await FinalizeRequest(rc.pubkey, SessionResult::InvalidRouter);
      co_return;
    }

    co_await FinalizeRequest(rc.pubkey, SessionResult::Establish);
  }

  runtime::Task<void>
  OutboundSessionMaker::FinalizeRequest(const RouterID& router, const SessionResult type)
  {
    auto finalize = [&] {
      const bool established = type == SessionResult::Establish;
      // NoLink is a local refusal or missing link; no connect attempt was made.
      const bool localRefusal = type == SessionResult::NoLink;
      const auto now = _router ? _router->Now() : llarp::time_now_ms();

      const bool hadPending = pendingSessions.erase(router) > 0;
      m_PendingLookups.resolve(m_Actor, router, type);

      if (established or (not localRefusal and hadPending))
      {
        auto& profilerActor = _profiler->Actor();
        profilerActor.dispatch([this, router, established]() -> runtime::Task<void> {
          if (established)
            co_await _profiler->MarkConnectSuccess(router);
          else
            co_await _profiler->MarkConnectTimeout(router);
        });

        auto& reachabilityActor = _reachability.Actor();
        reachabilityActor.dispatch([this, router, established, now]() -> runtime::Task<void> {
          if (established)
            co_await _reachability.RecordSuccess(router);
          else
            co_await _reachability.RecordFailure(router, now);
        });
      }
    };
    co_await m_Actor.invoke(finalize);
  }

  void
  OutboundSessionMaker::SetOurRouter(RouterID r)
  {
    us = std::move(r);
  }

}  // namespace llarp
