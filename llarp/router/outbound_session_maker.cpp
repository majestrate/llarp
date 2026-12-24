#include <llarp/util/alloc.h>
#include <llarp/router/outbound_session_maker.hpp>

#include <llarp/router/abstractrouter.hpp>
#include <llarp/util/logging.hpp>
#include <llarp/tooling/peer_stats_event.hpp>
#include <llarp/link/server.hpp>
#include <llarp/router_contact.hpp>
#include <llarp/nodedb.hpp>
#include <llarp/router/i_rc_lookup_handler.hpp>
#include <llarp/link/i_link_manager.hpp>
#include <llarp/util/thread/threading.hpp>
#include <llarp/crypto/crypto.hpp>
#include <utility>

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
      FinalizeRequest(router, SessionResult::InvalidRouter);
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
    FinalizeRequest(router, SessionResult::Timeout);
  }

  OutboundSessionMaker::~OutboundSessionMaker()
  {
    std::unordered_map<RouterID, WaitersQueue> remaining;
    {
      util::Lock l(_mutex);
      remaining = std::exchange(pendingWaiters, {});
      pendingSessions.clear();
    }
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

  bool
  OutboundSessionMaker::SessionWaiter::await_suspend(std::coroutine_handle<> h)
  {
    if (not owner._router->logicActor().on_actor() and not owner._router->logicActor().running())
    {
      result = SessionResult::NoLink;
      return false;
    }
    handle = h;
    bool alreadyPending = false;
    {
      util::Lock l(owner._mutex);
      auto itr_pair = owner.pendingWaiters.emplace(router, WaitersQueue{});
      itr_pair.first->second.push_back(this);
      alreadyPending = owner.pendingSessions.find(router) != owner.pendingSessions.end();
      if (not alreadyPending)
        owner.pendingSessions.emplace(router, nullptr);
    }

    if (rc)
    {
      owner._router->logicActor().dispatch(
          [&o = owner, r = std::move(*rc)]() mutable { return o.StartSessionToRC(std::move(r)); });
      return true;
    }

    if (alreadyPending)
    {
      log::debug(logcat, "has pending session to {}", router);
      return true;
    }

    owner._router->logicActor().dispatch([&o = owner, r = router] { return o.StartSessionTo(r); });
    return true;
  }

  runtime::Task<SessionResult>
  OutboundSessionMaker::CreateSessionTo(RouterID router)
  {
    co_return co_await SessionWaiter{.owner = *this, .router = router, .rc = std::nullopt};
  }

  void
  OutboundSessionMaker::EnsureSessionTo(RouterID router)
  {
    if (HavePendingSessionTo(router))
      return;
    _router->logicActor().dispatch(
        [this, router]() -> runtime::Task<void> { (void)co_await CreateSessionTo(router); });
  }

  runtime::Task<void>
  OutboundSessionMaker::StartSessionTo(RouterID router)
  {
    // short-circuit to success callback if we already have an outbound session
    // to the remote
    if (co_await _linkManager->HasOutboundSessionTo(router))
    {
      co_await _router->logicActor().schedule();
      FinalizeRequest(router, SessionResult::Establish);
      co_return;
    }
    co_await _router->logicActor().schedule();

    log::debug(logcat, "Creating session establish attempt to {}.", router);

    auto outcome = co_await _rcLookup->GetRC(router);
    co_await _router->logicActor().schedule();
    co_await OnRouterContactResult(router, outcome);
  }

  runtime::Task<SessionResult>
  OutboundSessionMaker::CreateSessionTo(RouterContact rc)
  {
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
      co_await _router->logicActor().schedule();
      FinalizeRequest(router, SessionResult::Establish);
      co_return;
    }
    co_await _router->logicActor().schedule();

    co_await GotRouterContact(router, std::move(rc));
  }

  bool
  OutboundSessionMaker::HavePendingSessionTo(const RouterID& router) const
  {
    util::Lock l(_mutex);
    return pendingSessions.find(router) != pendingSessions.end();
  }

  runtime::Task<void>
  OutboundSessionMaker::ConnectToRandomRouters(int numDesired)
  {
    co_await _router->logicActor().schedule();
    int remainingDesired = numDesired;
    std::set<RouterID> exclude{us};
    do
    {
      auto filter = [exclude](const auto& rc) -> bool { return exclude.count(rc.pubkey) == 0; };

      RouterContact other;
      if (const auto maybe = co_await _nodedb->GetRandom(filter))
      {
        other = *maybe;
      }
      else
        break;
      if (not co_await _router->logicActor().schedule())
        co_return;

      exclude.insert(other.pubkey);
      if (not _rcLookup->SessionIsAllowed(other.pubkey))
      {
        continue;
      }
      const bool has_session = co_await _linkManager->HasSessionTo(other.pubkey);
      co_await _router->logicActor().schedule();
      if (not(has_session || HavePendingSessionTo(other.pubkey)))
      {
        _router->logicActor().dispatch(
            [this, rc = std::move(other)]() mutable -> runtime::Task<void> {
              (void)co_await CreateSessionTo(std::move(rc));
            });
        --remainingDesired;
      }

    } while (remainingDesired > 0);
    log::debug(
        logcat,
        "connecting to {} out of {} random routers",
        numDesired - remainingDesired,
        numDesired);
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
    {
      std::unique_lock l{_mutex};

      auto itr = pendingSessions.find(router);

      if (itr == pendingSessions.end() or not itr->second)
      {
        co_return;
      }

      link = itr->second->link;
      rc = itr->second->rc;
    }

    if (not co_await link->TryEstablishTo(std::move(rc)))
    {
      co_await _router->logicActor().schedule();
      FinalizeRequest(router, SessionResult::EstablishFail);
    }
  }

  runtime::Task<void>
  OutboundSessionMaker::GotRouterContact(RouterID router, RouterContact rc)
  {
    {
      std::unique_lock l{_mutex};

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
        l.unlock();
        FinalizeRequest(router, SessionResult::NoLink);
        co_return;
      }

      auto session = std::make_shared<PendingSession>(rc, link);

      itr->second = session;
    }
    if (co_await ShouldConnectTo(router))
    {
      co_await _router->logicActor().schedule();
      co_await DoEstablish(router);
    }
    else
    {
      co_await _router->logicActor().schedule();
      FinalizeRequest(router, SessionResult::NoLink);
    }
  }

  runtime::Task<bool>
  OutboundSessionMaker::ShouldConnectTo(RouterID router) const
  {
    if (router == us or not _rcLookup->SessionIsAllowed(router))
      co_return false;
    if (co_await _linkManager->HasOutboundSessionTo(router))
      co_return false;
    if (_router->IsServiceNode())
      co_return true;

    size_t numPending = 0;
    {
      util::Lock lock(_mutex);
      if (pendingSessions.find(router) == pendingSessions.end())
        numPending += pendingSessions.size();
    }

    co_return (co_await _linkManager->NumberOfConnectedRouters()) + numPending
        < maxConnectedRouters;
  }

  void
  OutboundSessionMaker::InvalidRouter(const RouterID& router)
  {
    FinalizeRequest(router, SessionResult::InvalidRouter);
  }

  void
  OutboundSessionMaker::RouterNotFound(const RouterID& router)
  {
    FinalizeRequest(router, SessionResult::RouterNotFound);
  }

  runtime::Task<void>
  OutboundSessionMaker::OnRouterContactResult(
      const RouterID& router, const RCRequestOutcome& outcome)
  {
    if (not HavePendingSessionTo(router))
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
      FinalizeRequest(rc.pubkey, SessionResult::InvalidRouter);
      co_return;
    }

    FinalizeRequest(rc.pubkey, SessionResult::Establish);
  }

  void
  OutboundSessionMaker::CreatePendingSession(const RouterID& router)
  {
    util::Lock l(_mutex);
    pendingSessions.emplace(router, nullptr);
  }

  runtime::Task<void>
  OutboundSessionMaker::ResumeOnLoop(EventLoop_ptr loop, std::coroutine_handle<> coro)
  {
    co_await loop->schedule();
    coro.resume();
  }

  void
  OutboundSessionMaker::FinalizeRequest(const RouterID& router, const SessionResult type)
  {
    WaitersQueue movedWaiters;
    {
      util::Lock l(_mutex);

      if (type == SessionResult::Establish)
      {
        _profiler->MarkConnectSuccess(router);
      }
      else
      {
        // TODO: add non timeout related fail case
        _profiler->MarkConnectTimeout(router);
      }

      auto itr = pendingWaiters.find(router);

      if (itr != pendingWaiters.end())
      {
        movedWaiters.splice(movedWaiters.begin(), itr->second);
        pendingWaiters.erase(itr);
      }
    }

    for (auto* waiter : movedWaiters)
    {
      waiter->result = type;
      if (_loop)
        _loop->spawn(ResumeOnLoop(_loop, waiter->handle));
      else
        waiter->handle.resume();
    }

    {
      util::Lock l(_mutex);
      pendingSessions.erase(router);
    }
  }

}  // namespace llarp
