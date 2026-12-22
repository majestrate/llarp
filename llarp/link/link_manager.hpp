#pragma once

#include <llarp/link/i_link_manager.hpp>

#include <llarp/util/compare_ptr.hpp>
#include <llarp/util/decaying_hashset.hpp>
#include <llarp/link/server.hpp>

#include <llarp/constants/path.hpp>

#include <unordered_map>
#include <set>
#include <atomic>

namespace llarp
{
  struct IRouterContactManager;

  struct LinkManager final : public ILinkManager
  {
   public:
    ~LinkManager() override = default;

    LinkLayer_ptr
    GetCompatibleLink(const RouterContact& rc) const override;

    IOutboundSessionMaker*
    GetSessionMaker() const override;

    runtime::Task<ILinkSession::DeliveryStatus>
    SendTo(RouterID remote, ILinkSession::Message_t buf, uint16_t priority) override;

    runtime::Task<void>
    SendBatchNoWait(RouterID remote, std::vector<ILinkLayer::OutboundMessageItem> batch) override;

    runtime::Task<SessionLookupResult>
    LookupSession(RouterID remote) const override;

    runtime::Task<bool>
    HasSessionTo(RouterID remote) const override;

    runtime::Task<bool>
    HasOutboundSessionTo(RouterID remote) const override;

    runtime::Task<std::optional<bool>>
    SessionIsClient(RouterID remote) const override;

    runtime::Task<void>
    DeregisterPeer(RouterID remote) override;

    runtime::Task<void>
    PumpLinks() override;

    void
    TriggerPumpLinks() override;

    void
    AddLink(LinkLayer_ptr link, bool inbound = false) override;

    bool
    StartLinks() override;

    void
    Stop() override;

    runtime::Task<void>
    PersistSessionUntil(RouterID remote, llarp_time_t until) override;

    runtime::Task<std::vector<PeerInfo>>
    GetPeers(bool randomize = false) const override;

    void
    ForEachInboundLink(std::function<void(LinkLayer_ptr)> visit) const override;

    void
    ForEachOutboundLink(std::function<void(LinkLayer_ptr)> visit) const override;

    runtime::Task<size_t>
    NumberOfConnectedRouters() const override;

    runtime::Task<size_t>
    NumberOfConnectedClients() const override;

    size_t
    CachedConnectedRouters() const override
    {
      return m_CachedConnectedRouters.load(std::memory_order_relaxed);
    }

    size_t
    CachedConnectedClients() const override
    {
      return m_CachedConnectedClients.load(std::memory_order_relaxed);
    }

    runtime::Task<size_t>
    NumberOfPendingConnections() const override;

    runtime::Task<std::optional<RouterContact>>
    GetRandomConnectedRouter() const override;

    runtime::Task<void>
    CheckPersistingSessions(llarp_time_t now) override;

    void
    Init(IOutboundSessionMaker* sessionMaker);

   private:
    runtime::Task<LinkLayer_ptr>
    GetLinkWithSessionTo(RouterID remote) const;

    std::atomic<bool> stopping;
    mutable std::atomic<size_t> m_CachedConnectedRouters{0};
    mutable std::atomic<size_t> m_CachedConnectedClients{0};
    mutable util::Mutex _mutex;  // protects m_PersistingSessions

    using LinkSet = std::set<LinkLayer_ptr, ComparePtr<LinkLayer_ptr>>;

    LinkSet outboundLinks;
    LinkSet inboundLinks;

    // sessions to persist -> timestamp to end persist at
    std::unordered_map<RouterID, llarp_time_t> m_PersistingSessions GUARDED_BY(_mutex);

    std::unordered_map<RouterID, SessionStats> m_lastRouterStats;

    util::DecayingHashSet<RouterID> m_Clients{path::default_lifetime};

    IOutboundSessionMaker* _sessionMaker;
  };

}  // namespace llarp
