#pragma once

#include <llarp/router/i_rc_lookup_handler.hpp>
#include <llarp/runtime/single_flight.hpp>

#include <chrono>
#include <set>
#include <unordered_map>
#include <unordered_set>

struct llarp_dht_context;

namespace llarp
{
  class NodeDB;
  class EventLoop;
  struct ILinkManager;
}  // namespace llarp

namespace llarp::service
{
  struct Context;
}  // namespace llarp::service

namespace llarp::runtime
{
  class Actor;
}  // namespace llarp::runtime

namespace llarp
{

  struct RCLookupHandler final : public I_RCLookupHandler
  {
   public:
    RCLookupHandler(runtime::Actor& logicActor, runtime::Actor& worker, ILinkManager& linkManager);

    ~RCLookupHandler() override;

    /// Register `resolver` for `router` and defer a lookup if this caller is first.
    /// Must be called on `_logicActor`. Returns false without registering if
    /// `_logicActor` is not running.
    bool
    RegisterLookup(const RouterID& router, runtime::Resolver<RCRequestOutcome>* resolver);

    runtime::Task<RCRequestOutcome>
    GetRC(RouterID router, bool forceLookup = false) override;

    bool
    PathIsAllowed(const RouterID& remote) const override;

    bool
    SessionIsAllowed(const RouterID& remote) const override;

    runtime::Task<bool>
    CheckRC(RouterContact rc) const override;

    bool
    CheckRenegotiateValid(RouterContact newrc, RouterContact oldrc) override;

    runtime::Task<void>
    PeriodicUpdate(llarp_time_t now) override;

    runtime::Task<void>
    ExploreNetwork() override;

    size_t
    NumberOfStrictConnectRouters() const override;

    void
    Init(
        llarp_dht_context* dht,
        std::shared_ptr<NodeDB> nodedb,
        service::Context* hiddenServiceContext,
        const std::unordered_set<RouterID>& strictConnectPubkeys,
        const std::set<RouterContact>& bootstrapRCList,
        bool isServiceNode_arg);

   private:
    runtime::Task<void>
    DoLookup(RouterID router);

    runtime::Task<void>
    FetchRC(RouterID router);

    void
    LaunchLookup(RouterID router);

    runtime::Task<void>
    HandleDHTLookupResult(RouterID remote, std::vector<RouterContact> results);

    bool
    HavePendingLookup(RouterID remote) const;

    bool
    RemoteInBootstrap(const RouterID& remote) const;

    void
    FinalizeRequest(const RouterID& router, const RouterContact* const rc, RCRequestResult result);

    llarp_dht_context* _dht = nullptr;
    std::shared_ptr<NodeDB> _nodedb;
    runtime::Actor& _worker;
    service::Context* _hiddenServiceContext = nullptr;
    ILinkManager& _linkManager;
    runtime::Actor& _logicActor;

    /// explicit set of routers we will connect to directly (not for service nodes)
    std::unordered_set<RouterID> _strictConnectPubkeys;

    std::set<RouterContact> _bootstrapRCList;
    std::unordered_set<RouterID> _bootstrapRouterIDList;

    runtime::SingleFlight<RouterID, RCRequestOutcome> m_PendingLookups;

    bool isServiceNode = false;

    using TimePoint = std::chrono::steady_clock::time_point;
    std::unordered_map<RouterID, TimePoint> _routerLookupTimes;
  };

}  // namespace llarp
