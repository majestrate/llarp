#pragma once

#include <llarp/path/pathbuilder.hpp>
#include <llarp/service/info.hpp>
#include <llarp/service/outbound_handshake.hpp>
#include <llarp/service/outbound_intro_lookup.hpp>
#include <llarp/service/outbound_intro_selector.hpp>
#include <llarp/service/outbound_tx.hpp>

#include <unordered_map>
#include <unordered_set>

namespace llarp::service
{
  struct Endpoint;
  struct IDataHandler;

  /// context needed to initiate an outbound hidden service session
  struct OutboundContext : public std::enable_shared_from_this<OutboundContext>,
                           public path::Builder
  {
    OutboundContext(const IntroSet& introSet, Endpoint* parent);

    ~OutboundContext() override;

    IDataHandler* const m_DataHandler;
    Endpoint* const m_Endpoint;
    const llarp_time_t createdAt;
    ServiceInfo remoteIdent;
    Introduction remoteIntro;
    llarp_time_t sendTimeout = path::build_timeout;
    llarp_time_t connectTimeout = path::build_timeout * 2;
    llarp_time_t shiftTimeout = (path::build_timeout * 5) / 2;
    SharedSecret sharedKey;
    ConvoTag currentConvoTag;
    bool markedBad = false;

    bool
    Send(std::shared_ptr<ProtocolFrame> f, path::Path_ptr path);

    void
    FlushUpstream();

    runtime::Task<void>
    FlushUpstreamAsync();

    void
    AsyncEncryptAndSendTo(std::vector<std::vector<byte_t>> payloads, ProtocolType t);

    runtime::Task<void>
    Tick(llarp_time_t now) override;

    void
    BlacklistSNode(const RouterID) override;

    bool
    ShouldBundleRC() const override;

    path::PathSet_ptr
    GetSelf() override;

    std::shared_ptr<void>
    SelfRef();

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

    /// update the current selected intro to be a new best introduction
    /// return true if we have changed intros
    bool
    ShiftIntroduction(bool rebuild = true);

    /// shift the intro off the current router it is using
    void
    ShiftIntroRouter(const RouterID remote);

    /// mark the current remote intro as bad
    void
    MarkCurrentIntroBad(llarp_time_t now);

    void
    MarkIntroBad(const Introduction& marked, llarp_time_t now);

    /// Return true if `intro` currently has an active bad-intro penalty at `now`.
    bool
    IsIntroBad(const Introduction& intro, llarp_time_t now) const;

    /// Currently staged next introduction (exposed for diagnostics and tests).
    const Introduction&
    NextIntro() const noexcept
    {
      return m_Intros.nextIntro;
    }

    /// return true if we are ready to send
    bool
    ReadyToSend() const;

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
    AsyncGenIntro(std::span<const byte_t>, ProtocolType t);

    bool
    AwaitingAuth() const noexcept;

    void
    ResolveAuth(AuthResult result);

    void
    FailPendingAuth(AuthResult result);

    runtime::Task<AuthResult>
    AsyncSendAuth();

    /// issues a lookup to find the current intro set of the remote service
    void
    UpdateIntroSet();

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
    IntroGenerated() const;
    bool
    IntroSent() const;

    void
    SendPacketsToRemote();

    bool
    HandleStoppedHiddenServiceFrame(path::Path_ptr p, const ProtocolFrame& frame);

    const dht::Key_t location;
    const Address addr;
    OutboundIntroSelector m_Intros;
    OutboundIntroLookup m_IntroLookup;
    OutboundHandshake m_Handshake;
    OutboundTX m_TX;
    llarp_time_t m_LastInboundTraffic = 0s;
    llarp_time_t m_LastKeepAliveAt = 0s;
    llarp_time_t m_LastDeadResetAt = 0s;

    bool m_GotInboundTraffic = false;
  };

}  // namespace llarp::service
