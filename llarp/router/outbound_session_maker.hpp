#pragma once

#include <llarp/router/i_outbound_session_maker.hpp>

#include <llarp/router/i_rc_lookup_handler.hpp>
#include <llarp/runtime/actor.hpp>

#include <llarp/profiling.hpp>
#include <llarp/router/connect_reachability_tracker.hpp>

#include <unordered_map>
#include <list>
#include <memory>
#include <vector>

namespace llarp
{
  struct PendingSession;

  struct ILinkManager;
  struct I_RCLookupHandler;

  struct OutboundSessionMaker final : public IOutboundSessionMaker
  {
    struct SessionWaiter
    {
      OutboundSessionMaker& owner;
      RouterID router{};
      std::optional<RouterContact> rc{};
      SessionResult result{SessionResult::Timeout};
      std::coroutine_handle<> handle{};

      bool
      await_ready() const noexcept
      {
        return false;
      }

      bool
      await_suspend(std::coroutine_handle<> h);

      SessionResult
      await_resume() const noexcept
      {
        return result;
      }
    };

    using WaitersQueue = std::list<SessionWaiter*>;

   public:
    explicit OutboundSessionMaker(runtime::Actor& actor);

    ~OutboundSessionMaker() override;

    bool
    OnSessionEstablished(ILinkSession* session) override;

    void
    OnConnectTimeout(ILinkSession* session) override;

    runtime::Task<SessionResult>
    CreateSessionTo(RouterID router) override;

    runtime::Task<SessionResult>
    CreateSessionTo(RouterContact rc) override;

    void
    MakeSessionTo(RouterID router) override;

    runtime::Task<bool>
    HavePendingSessionTo(const RouterID& router) const override;

    runtime::Task<void>
    ConnectToRandomRouters(int numDesired) override;

    /// attempt a session with every known public relay we are not already connected to
    runtime::Task<void>
    ConnectToAllRelays();

    runtime::Task<bool>
    ShouldConnectTo(RouterID router) const override;

    /// routers whose RCs should be purged after an hour of failed connects
    runtime::Task<std::vector<RouterID>>
    TakeExpiredUnreachable(llarp_time_t now);

    /// clear the unreachable mark after a live session is observed
    runtime::Task<void>
    MarkReachable(const RouterID& router);

    void
    Init(
        AbstractRouter* router,
        ILinkManager* linkManager,
        I_RCLookupHandler* rcLookup,
        Profiling* profiler,
        EventLoop_ptr loop,
        runtime::Actor& worker);

    void
    SetOurRouter(RouterID r)
    {
      us = std::move(r);
    }

    runtime::Actor&
    Actor() noexcept;

    const runtime::Actor&
    Actor() const noexcept;

    /// always maintain this many connections to other routers
    size_t minConnectedRouters = 4;
    /// hard upperbound limit on the number of router to router connections
    size_t maxConnectedRouters = 6;

   private:
    static runtime::Task<void>
    ResumeOnLoop(EventLoop_ptr loop, std::coroutine_handle<> coro);

    runtime::Task<void>
    StartSessionTo(RouterID router);

    runtime::Task<void>
    StartSessionToRC(RouterContact rc);

    runtime::Task<void>
    DoEstablish(RouterID router);

    runtime::Task<void>
    GotRouterContact(RouterID router, RouterContact rc);

    void
    InvalidRouter(const RouterID& router);

    void
    RouterNotFound(const RouterID& router);

    runtime::Task<void>
    OnRouterContactResult(const RouterID& router, const RCRequestOutcome& outcome);

    runtime::Task<void>
    VerifyRC(RouterContact rc);

    runtime::Task<void>
    FinalizeRequest(const RouterID& router, const SessionResult type);

    void
    RegisterWaiter(SessionWaiter* waiter);

    void
    ResumeWaiter(SessionWaiter* waiter);

    runtime::Actor& m_Actor;

    std::unordered_map<RouterID, std::shared_ptr<PendingSession>> pendingSessions;

    std::unordered_map<RouterID, WaitersQueue> pendingWaiters;

    AbstractRouter* _router = nullptr;
    ILinkManager* _linkManager = nullptr;
    I_RCLookupHandler* _rcLookup = nullptr;
    Profiling* _profiler = nullptr;
    ConnectReachabilityTracker _reachability;
    std::shared_ptr<NodeDB> _nodedb;
    EventLoop_ptr _loop;
    runtime::Actor* _worker = nullptr;
    RouterID us;
  };

}  // namespace llarp
