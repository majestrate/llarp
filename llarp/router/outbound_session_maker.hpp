#pragma once

#include <llarp/router/i_outbound_session_maker.hpp>

#include <llarp/router/i_rc_lookup_handler.hpp>
#include <llarp/runtime/actor.hpp>
#include <llarp/util/thread/threading.hpp>

#include <llarp/profiling.hpp>

#include <unordered_map>
#include <list>
#include <memory>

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
    ~OutboundSessionMaker() override;

    bool
    OnSessionEstablished(ILinkSession* session) override;

    void
    OnConnectTimeout(ILinkSession* session) override;

    runtime::Task<SessionResult>
    CreateSessionTo(RouterID router) override EXCLUDES(_mutex);

    runtime::Task<SessionResult>
    CreateSessionTo(RouterContact rc) override EXCLUDES(_mutex);

    void
    EnsureSessionTo(RouterID router) override EXCLUDES(_mutex);

    bool
    HavePendingSessionTo(const RouterID& router) const override EXCLUDES(_mutex);

    runtime::Task<void>
    ConnectToRandomRouters(int numDesired) override;

    runtime::Task<bool>
    ShouldConnectTo(RouterID router) const override EXCLUDES(_mutex);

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
    DoEstablish(RouterID router) EXCLUDES(_mutex);

    runtime::Task<void>
    GotRouterContact(RouterID router, RouterContact rc) EXCLUDES(_mutex);

    void
    InvalidRouter(const RouterID& router);

    void
    RouterNotFound(const RouterID& router);

    runtime::Task<void>
    OnRouterContactResult(const RouterID& router, const RCRequestOutcome& outcome);

    runtime::Task<void>
    VerifyRC(RouterContact rc);

    void
    CreatePendingSession(const RouterID& router) EXCLUDES(_mutex);

    void
    FinalizeRequest(const RouterID& router, const SessionResult type) EXCLUDES(_mutex);

    mutable util::Mutex _mutex;  // protects pendingSessions, pendingCallbacks

    std::unordered_map<RouterID, std::shared_ptr<PendingSession>> pendingSessions
        GUARDED_BY(_mutex);

    std::unordered_map<RouterID, WaitersQueue> pendingWaiters GUARDED_BY(_mutex);

    AbstractRouter* _router = nullptr;
    ILinkManager* _linkManager = nullptr;
    I_RCLookupHandler* _rcLookup = nullptr;
    Profiling* _profiler = nullptr;
    std::shared_ptr<NodeDB> _nodedb;
    EventLoop_ptr _loop;
    runtime::Actor* _worker = nullptr;
    RouterID us;
  };

}  // namespace llarp
