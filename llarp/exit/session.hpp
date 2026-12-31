#pragma once

#include <llarp/service/protocol_type.hpp>
#include <llarp/net/ip_packet.hpp>
#include <llarp/path/pathbuilder.hpp>
#include <llarp/routing/transfer_traffic_message.hpp>
#include <llarp/constants/path.hpp>
#include <llarp/runtime/waiter.hpp>

#include <coroutine>
#include <deque>
#include <queue>

namespace llarp
{
  class EndpointBase;
}  // namespace llarp

namespace llarp::routing
{
  struct ObtainExitMessage;
}  // namespace llarp::routing

namespace llarp::vpn
{
  class IPacketSink;
}  // namespace llarp::vpn

namespace llarp::quic
{
  class TunnelManager;
}  // namespace llarp::quic

namespace llarp::exit
{
  struct BaseSession;

  using BaseSession_ptr = std::shared_ptr<BaseSession>;

  static constexpr auto LifeSpan = path::default_lifetime;

  /// a persisting exit session with an exit router
  struct BaseSession : public llarp::path::Builder, public std::enable_shared_from_this<BaseSession>
  {
    static constexpr size_t MaxUpstreamQueueLength = 256;

    BaseSession(
        const llarp::RouterID& exitRouter,
        std::shared_ptr<vpn::IPacketSink> sink,
        AbstractRouter* r,
        size_t numpaths,
        size_t hoplen,
        EndpointBase* parent);

    ~BaseSession() override;

    std::shared_ptr<path::PathSet>
    GetSelf() override;

    std::weak_ptr<path::PathSet>
    GetWeak() override;

    void
    BlacklistSNode(const RouterID snode) override;

    bool
    ShouldBundleRC() const override;

    void
    ResetInternalState() override;

    bool UrgentBuild(llarp_time_t) const override;

    void
    HandlePathDied(llarp::path::Path_ptr p) override;

    runtime::Task<std::optional<std::vector<RouterContact>>>
    GetHopsForBuild() override;

    bool
    ShouldBuildMore(llarp_time_t now) const override;

    void
    HandlePathBuilt(llarp::path::Path_ptr p) override;

    bool
    QueueUpstreamTraffic(llarp::net::IPPacket pkt, const size_t packSize, service::ProtocolType t);

    /// flush upstream to exit via paths
    bool
    FlushUpstream();

    /// flush downstream to user via tun
    void
    FlushDownstream();

    runtime::Task<void>
    LookupAndConnectExit();

    path::PathRole
    GetRoles() const override;

    /// send close and stop session
    bool
    Stop() override;

    bool
    IsReady() const;

    const llarp::RouterID
    Endpoint() const;

    std::optional<PathID_t>
    CurrentPath() const;

    bool
    IsExpired(llarp_time_t now) const;

    bool
    LoadIdentityFromFile(const char* fname);

    struct ReadyWaiter
    {
      BaseSession& owner;
      runtime::Resolver<BaseSession_ptr> resolver{};
      bool registered = false;

      explicit ReadyWaiter(BaseSession& o) noexcept;
      ReadyWaiter(const ReadyWaiter&) = delete;
      ReadyWaiter&
      operator=(const ReadyWaiter&) = delete;
      ~ReadyWaiter();

      bool
      await_ready() const noexcept;

      void
      await_suspend(std::coroutine_handle<> h);

      BaseSession_ptr
      await_resume();
    };

    ReadyWaiter
    WaitReady();

   protected:
    llarp::RouterID m_ExitRouter;
    llarp::SecretKey m_ExitIdentity;
    std::shared_ptr<vpn::IPacketSink> m_PacketSink;

    virtual void
    PopulateRequest(llarp::routing::ObtainExitMessage& msg) const = 0;

    bool
    HandlePathDataDrop(llarp::path::Path_ptr p, const llarp::PathID_t& path, uint64_t s) override;

    bool
    HandleGotExit(llarp::path::Path_ptr p, llarp_time_t b);

    bool
    HandlePathExitTraffic(
        llarp::path::Path_ptr p,
        std::span<const byte_t> buf,
        uint64_t seqno,
        service::ProtocolType t) override;

   private:
    std::set<RouterID> m_SnodeBlacklist;

    using UpstreamTrafficQueue_t = std::deque<llarp::routing::TransferTrafficMessage>;
    using TieredQueue_t = std::map<uint8_t, UpstreamTrafficQueue_t>;
    TieredQueue_t m_Upstream;

    PathID_t m_CurrentPath;

    using DownstreamPkt = std::pair<uint64_t, llarp::net::IPPacket>;

    struct DownstreamPktSorter
    {
      bool
      operator()(const DownstreamPkt& left, const DownstreamPkt& right) const;
    };

    using DownstreamTrafficQueue_t =
        std::priority_queue<DownstreamPkt, std::vector<DownstreamPkt>, DownstreamPktSorter>;
    DownstreamTrafficQueue_t m_Downstream;

    uint64_t m_Counter;
    llarp_time_t m_LastUse;

    std::vector<ReadyWaiter*> m_PendingWaiters;
    const bool m_BundleRC;

    void
    CallPendingCallbacks(bool success);
  };

  struct ExitSession final : public BaseSession
  {
    ExitSession(
        const llarp::RouterID& snodeRouter,
        std::shared_ptr<vpn::IPacketSink> sink,
        AbstractRouter* r,
        size_t numpaths,
        size_t hoplen,
        EndpointBase* parent);

    ~ExitSession() override = default;

    std::string
    Name() const override;

    void
    SendPacketToRemote(std::span<const byte_t> pkt, service::ProtocolType t) override;

   protected:
    void
    PopulateRequest(llarp::routing::ObtainExitMessage& msg) const override;
  };

  struct SNodeSession final : public BaseSession
  {
    SNodeSession(
        const llarp::RouterID& snodeRouter,
        std::shared_ptr<vpn::IPacketSink> sink,
        AbstractRouter* r,
        size_t numpaths,
        size_t hoplen,
        bool useRouterSNodeKey,
        EndpointBase* parent);

    ~SNodeSession() override = default;

    std::string
    Name() const override;

    void
    SendPacketToRemote(std::span<const byte_t> pkt, service::ProtocolType t) override;

   protected:
    void
    PopulateRequest(llarp::routing::ObtainExitMessage& msg) const override;
  };

}  // namespace llarp::exit
