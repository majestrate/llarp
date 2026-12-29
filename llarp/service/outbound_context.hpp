#pragma once

#include <llarp/path/pathbuilder.hpp>
#include <llarp/service/sendcontext.hpp>

#include <unordered_map>
#include <unordered_set>

namespace llarp::service
{
  struct AsyncKeyExchange;
  struct Endpoint;

  /// context needed to initiate an outbound hidden service session
  struct OutboundContext : public SendContext,
                           public std::enable_shared_from_this<OutboundContext>,
                           public path::Builder
  {
    OutboundContext(const IntroSet& introSet, Endpoint* parent);

    ~OutboundContext() override;

    runtime::Task<void>
    Tick(llarp_time_t now) override;

    void
    BlacklistSNode(const RouterID) override;

    bool
    ShouldBundleRC() const override;

    path::PathSet_ptr
    GetSelf() override;

    std::shared_ptr<void>
    SelfRef() override;

    std::weak_ptr<path::PathSet>
    GetWeak() override;

    Address
    Addr() const;

    bool
    Stop() override;

    bool
    HandlePathDataDrop(path::Path_ptr p, const PathID_t& dst, uint64_t s) override;

    void
    HandlePathDied(path::Path_ptr p) override;

    /// set to true if we are updating the remote introset right now
    bool updatingIntroSet;

    /// update the current selected intro to be a new best introduction
    /// return true if we have changed intros
    bool
    ShiftIntroduction(bool rebuild = true) override;

    /// shift the intro off the current router it is using
    void
    ShiftIntroRouter(const RouterID remote) override;

    /// mark the current remote intro as bad
    void
    MarkCurrentIntroBad(llarp_time_t now) override;

    void
    MarkIntroBad(const Introduction& marked, llarp_time_t now);

    /// Return true if `intro` currently has an active bad-intro penalty at `now`.
    bool
    IsIntroBad(const Introduction& intro, llarp_time_t now) const;

    /// Currently staged next introduction (exposed for diagnostics and tests).
    const Introduction&
    NextIntro() const noexcept
    {
      return m_NextIntro;
    }

    /// return true if we are ready to send
    bool
    ReadyToSend() const;

    runtime::Task<OutboundContext*>
    WaitUntilReady(llarp_time_t timeout);

    /// for exits
    void
    SendPacketToRemote(std::span<const byte_t>, ProtocolType t) override;

    void
    SendPacketToRemote(std::vector<byte_t>&& buf, ProtocolType t);

    bool
    ShouldBuildMore(llarp_time_t now) const override;

    /// pump internal state
    /// return true to mark as dead
    bool
    Pump(llarp_time_t now);

    /// return true if it's safe to remove ourselves
    bool
    IsDone(llarp_time_t now) const;

    void
    AsyncGenIntro(std::span<const byte_t>, ProtocolType t) override;

    /// issues a lookup to find the current intro set of the remote service
    void
    UpdateIntroSet() override;

    void
    HandlePathBuilt(path::Path_ptr path) override;

    void
    HandlePathBuildTimeout(path::Path_ptr path) override;

    void
    HandlePathBuildFailedAt(path::Path_ptr path, RouterID hop) override;

    runtime::Task<std::optional<std::vector<RouterContact>>>
    GetHopsForBuild() override;

    runtime::Task<void>
    HandleHiddenServiceFrame(path::Path_ptr p, ProtocolFrame frame);

    runtime::Task<bool>
    HandlePathHiddenServiceFrame(path::Path_ptr p, service::ProtocolFrame&& frame) override;

    bool
    HandlePathHiddenServiceFrameFast(path::Path_ptr p, service::ProtocolFrame&& frame) override;

    std::string
    Name() const override;

    void
    KeepAlive();

    void
    MarkInboundTrafficVerified(llarp_time_t now);

    bool
    ShouldKeepAlive(llarp_time_t now) const;

    const IntroSet&
    GetCurrentIntroSet() const;

    llarp_time_t
    RTT() const;

    bool
    OnIntroSetUpdate(
        const Address& addr,
        std::optional<IntroSet> i,
        const RouterID& endpoint,
        llarp_time_t,
        uint64_t relayOrder);

   private:
    /// swap remoteIntro with next intro
    void
    SwapIntros();

    bool
    IntroGenerated() const override;
    bool
    IntroSent() const override;

    void
    SendPacketsToRemote();

    bool
    HandleStoppedHiddenServiceFrame(path::Path_ptr p, const ProtocolFrame& frame);

    void
    PruneBadIntros(llarp_time_t now);

    std::optional<Introduction>
    SelectDiverseIntro(const RouterID& avoidRouter, llarp_time_t now, bool preferSameRouter) const;

    struct BadIntroEntry
    {
      llarp_time_t expiresAt = 0s;
      uint32_t strikes = 0;
    };

    static constexpr llarp_time_t BadIntroBaseTTL = 30s;
    static constexpr llarp_time_t BadIntroMaxTTL = 120s;

    const dht::Key_t location;
    const Address addr;
    uint64_t m_UpdateIntrosetTX = 0;
    IntroSet currentIntroSet;
    Introduction m_NextIntro;
    std::unordered_map<Introduction, BadIntroEntry> m_BadIntros;
    llarp_time_t lastShift = 0s;
    llarp_time_t m_LastInboundTraffic = 0s;
    struct ReadyWaiter
    {
      std::coroutine_handle<> handle{};
      OutboundContext* result = nullptr;
      bool resolved = false;
    };

    void
    ResolveReadyWaiters(OutboundContext* result);

    std::vector<ReadyWaiter*> m_ReadyWaiters;
    llarp_time_t m_LastIntrosetUpdateAt = 0s;
    llarp_time_t m_LastKeepAliveAt = 0s;
    llarp_time_t m_LastDeadResetAt = 0s;

    std::unordered_map<ProtocolType, std::vector<std::vector<byte_t>>> m_WriteQueues;
    uint16_t m_LookupFails = 0;
    uint16_t m_BuildFails = 0;
    bool m_GotInboundTraffic = false;
    bool generatedIntro = false;
    bool sentIntro = false;
    std::atomic<bool> m_SendScheduled{false};

    static runtime::Task<void>
    WaitReadyTimeout(
        EventLoop_ptr loop,
        std::shared_ptr<path::PathSet> epKeepAlive,
        runtime::Actor& resumeOn,
        std::weak_ptr<OutboundContext> weak,
        llarp_time_t sleep_for);
  };

}  // namespace llarp::service
