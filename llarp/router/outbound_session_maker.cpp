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
    auto remaining = std::exchange(pendingWaiters, {});
    pendingSessions.clear();
    for (auto& [router, waiters] : remaining)
    {
      for (auto* waiter : waiters)
      {
        waiter->result = SessionResult::NoLink;
        if (auto h = std::exchange(waiter->handle, {}))
          h.resume();
      }
    }
  }

  void
  OutboundSessionMaker::ResumeWaiter(SessionWaiter* waiter)
  {
    if (_loop)
      _loop->spawn(ResumeOnLoop(_loop, waiter->handle));
    else
      waiter->handle.resume();
  }

  void
  OutboundSessionMaker::RegisterWaiter(SessionWaiter* waiter)
  {
    auto itr_pair = pendingWaiters.emplace(waiter->router, WaitersQueue{});
    itr_pair.first->second.push_back(waiter);
    const bool alreadyPending = pendingSessions.find(waiter->router) != pendingSessions.end();
    if (not alreadyPending)
      pendingSessions.emplace(waiter->router, nullptr);

    if (alreadyPending)
    {
      log::debug(logcat, "has pending session to {}", waiter->router);
      return;
    }

    if (waiter->rc)
    {
      m_Actor.dispatch(
          [this, r = std::move(*waiter->rc)]() mutable { return StartSessionToRC(std::move(r)); });
      return;
    }

    m_Actor.dispatch([this, r = waiter->router] { return StartSessionTo(r); });
  }

  bool
  OutboundSessionMaker::SessionWaiter::await_suspend(std::coroutine_handle<> h)
  {
    // Registration must happen on the session actor. CreateSessionTo hops first
    // so a failed post cannot leave this waiter suspended and unregistered.
    if (not owner.m_Actor.on_actor())
    {
      result = SessionResult::NoLink;
      return false;
    }
    handle = h;
    owner.RegisterWaiter(this);
    return true;
  }

  runtime::Task<SessionResult>
  OutboundSessionMaker::CreateSessionTo(RouterID router)
  {
    if (not m_Actor.on_actor())
    {
      if (not m_Actor.running())
        co_return SessionResult::NoLink;
      if (not co_await m_Actor.schedule())
        co_return SessionResult::NoLink;
    }
    co_return co_await SessionWaiter{.owner = *this, .router = router, .rc = std::nullopt};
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
    if (not co_await m_Actor.schedule())
      co_return;

    log::debug(logcat, "Creating session establish attempt to {}.", router);

    auto outcome = co_await _rcLookup->GetRC(router);
    if (not co_await m_Actor.schedule())
      co_return;
    co_await OnRouterContactResult(router, outcome);
  }

  runtime::Task<SessionResult>
  OutboundSessionMaker::CreateSessionTo(RouterContact rc)
  {
    if (not m_Actor.on_actor())
    {
      if (not m_Actor.running())
        co_return SessionResult::NoLink;
      if (not co_await m_Actor.schedule())
        co_return SessionResult::NoLink;
    }
    const RouterID router{rc.pubkey};
    co_return co_await SessionWaiter{.owner = *this, .router = router, .rc = std::move(rc)};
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
    if (not co_await m_Actor.schedule())
      co_return;

    co_await GotRouterContact(router, std::move(rc));
  }

  runtime::Task<bool>
  OutboundSessionMaker::HavePendingSessionTo(const RouterID& router) const
  {
    if (m_Actor.running() and not co_await m_Actor.schedule())
      co_return false;
    co_return pendingSessions.find(router) != pendingSessions.end();
  }

  runtime::Task<void>
  OutboundSessionMaker::ConnectToRandomRouters(int numDesired)
  {
    if (not co_await m_Actor.schedule())
      co_return;
    int remainingDesired = numDesired;
    std::set<RouterID> exclude{us};
    const bool client = _router and not _router->IsServiceNode();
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
      if (not co_await m_Actor.schedule())
        co_return;

      exclude.insert(other.pubkey);
      if (not _rcLookup->SessionIsAllowed(other.pubkey))
      {
        continue;
      }
      const bool has_session = co_await _linkManager->HasSessionTo(other.pubkey);
      if (not co_await m_Actor.schedule())
        co_return;
      if (not(has_session || co_await HavePendingSessionTo(other.pubkey)))
      {
        m_Actor.dispatch([this, rc = std::move(other)]() mutable -> runtime::Task<void> {
          (void)co_await CreateSessionTo(std::move(rc));
        });
        --remainingDesired;
      }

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
        if (not co_await m_Actor.schedule())
          co_return;

        exclude.insert(other.pubkey);
        if (not _rcLookup->SessionIsAllowed(other.pubkey))
          continue;
        const bool has_session = co_await _linkManager->HasSessionTo(other.pubkey);
        if (not co_await m_Actor.schedule())
          co_return;
        if (not(has_session || co_await HavePendingSessionTo(other.pubkey)))
        {
          log::info(logcat, "returning to bootstrap node {}", RouterID{other.pubkey});
          m_Actor.dispatch([this, rc = std::move(other)]() mutable -> runtime::Task<void> {
            (void)co_await CreateSessionTo(std::move(rc));
          });
          --remainingDesired;
        }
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
    if (not co_await m_Actor.schedule())
      co_return;

    std::vector<RouterContact> candidates;
    co_await _nodedb->VisitAll([&candidates, self = us](const RouterContact& rc) {
      if (RouterID{rc.pubkey} == self)
        return;
      if (not rc.IsPublicRouter())
        return;
      if (not rc.pubkey.IsValidIdentity())
        return;
      candidates.push_back(rc);
    });
    if (not co_await m_Actor.schedule())
      co_return;

    size_t started = 0;
    for (const auto& rc : candidates)
    {
      const RouterID router{rc.pubkey};
      if (not _rcLookup->SessionIsAllowed(router))
        continue;
      const bool badForConnect = _profiler and co_await _profiler->IsBadForConnect(router);
      if (not co_await m_Actor.schedule())
        co_return;
      if (badForConnect)
        continue;
      if (co_await _linkManager->HasSessionTo(router))
        continue;
      if (not co_await m_Actor.schedule())
        co_return;
      if (co_await HavePendingSessionTo(router))
        continue;
      if (not co_await m_Actor.schedule())
        co_return;

      MakeSessionTo(router);
      ++started;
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
    if (m_Actor.running() and not co_await m_Actor.schedule())
      co_return;

    auto itr = pendingSessions.find(router);

    if (itr == pendingSessions.end() or not itr->second)
    {
      co_return;
    }

    auto link = itr->second->link;
    auto rc = itr->second->rc;

    if (not co_await link->TryEstablishTo(std::move(rc)))
    {
      co_await FinalizeRequest(router, SessionResult::EstablishFail);
    }
  }

  runtime::Task<void>
  OutboundSessionMaker::GotRouterContact(RouterID router, RouterContact rc)
  {
    if (m_Actor.running() and not co_await m_Actor.schedule())
      co_return;

    // in case other request found RC for this router after this request was
    // made
    auto itr = pendingSessions.find(router);
    if (itr == pendingSessions.end())
    {
      co_return;
    }

    LinkLayer_ptr link = _linkManager->GetCompatibleLink(rc);

    if (not link)
    {
      co_await FinalizeRequest(router, SessionResult::NoLink);
      co_return;
    }

    itr->second = std::make_shared<PendingSession>(rc, link);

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

    if (m_Actor.running() and not co_await m_Actor.schedule())
      co_return false;

    size_t numPending = 0;
    if (pendingSessions.find(router) == pendingSessions.end())
      numPending += pendingSessions.size();

    co_return (co_await _linkManager->NumberOfConnectedRouters()) + numPending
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
        RouterNotFound(router);
        break;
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
  OutboundSessionMaker::ResumeOnLoop(EventLoop_ptr loop, std::coroutine_handle<> coro)
  {
    co_await loop->schedule();
    coro.resume();
  }

  runtime::Task<void>
  OutboundSessionMaker::FinalizeRequest(const RouterID& router, const SessionResult type)
  {
    if (m_Actor.running() and not co_await m_Actor.schedule())
      co_return;

    WaitersQueue movedWaiters;
    const bool established = type == SessionResult::Establish;
    // NoLink is a local refusal or missing link; no connect attempt was made.
    const bool localRefusal = type == SessionResult::NoLink;
    const auto now = _router ? _router->Now() : llarp::time_now_ms();

    auto itr = pendingWaiters.find(router);

    if (itr != pendingWaiters.end())
    {
      movedWaiters.splice(movedWaiters.begin(), itr->second);
      pendingWaiters.erase(itr);
    }

    const bool hadPending = pendingSessions.erase(router) > 0;

    for (auto* waiter : movedWaiters)
    {
      waiter->result = type;
      ResumeWaiter(waiter);
    }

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
  }

}  // namespace llarp
