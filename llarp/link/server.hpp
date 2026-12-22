#pragma once

#include <llarp/crypto/types.hpp>
#include <llarp/ev/ev.hpp>
#include <llarp/link/session.hpp>
#include <llarp/net/sock_addr.hpp>
#include <llarp/router_contact.hpp>
#include <llarp/util/thread/queue.hpp>
#include <llarp/util/thread/threading.hpp>
#include <llarp/config/key_manager.hpp>
#include <llarp/runtime/actor.hpp>

#include <atomic>
#include <concepts>
#include <list>
#include <memory>
#include <optional>
#include <ranges>
#include <span>
#include <tuple>
#include <type_traits>
#include <unordered_map>
#include <vector>

namespace llarp
{

  struct AbstractRouter;

  /// Snapshot of an established/pending session safe to pass across actor threads.
  struct PeerInfo
  {
    RouterID pubkey;
    RouterContact rc;
    SockAddr remoteAddr;
    bool established = false;
    bool isRelay = false;
    bool isOutbound = false;
  };

  /// Delegate interface for link-layer events, signing, and RC access.
  struct ILinkEventHandler
  {
    virtual ~ILinkEventHandler() = default;

    /// get our RouterContact for link introduction messages
    virtual const RouterContact&
    GetOurRC() const = 0;

    /// handle an inbound link-layer message from a session
    virtual runtime::Task<bool>
    HandleLinkMessage(std::shared_ptr<ILinkSession> session, std::span<const byte_t> data) = 0;

    /// handle a batch of inbound link-layer messages from a session in a single actor hop
    virtual runtime::Task<void>
    HandleLinkMessages(
        std::shared_ptr<ILinkSession> session, std::vector<ILinkSession::Message_t> msgs)
    {
      for (const auto& msg : msgs)
        co_await HandleLinkMessage(session, msg);
    }

    /// sign a buffer with our identity key
    virtual runtime::Task<bool>
    SignLinkBuffer(Signature& sig, std::span<const byte_t> buf) = 0;

    /// called before attempting an outbound connection
    virtual runtime::Task<void>
    OnBeforeConnect(RouterContact rc)
    {
      (void)rc;
      co_return;
    }

    /// called when a session handshake completes
    virtual runtime::Task<void>
    OnSessionEstablished(std::shared_ptr<ILinkSession> session, bool inbound) = 0;

    /// called when a session receives a renegotiation LIM
    virtual runtime::Task<void>
    OnSessionRenegotiate(RouterContact newrc, RouterContact oldrc) = 0;

    /// called when an unestablished outbound session times out
    virtual runtime::Task<void>
    OnConnectionTimedOut(std::shared_ptr<ILinkSession> session) = 0;

    /// called when all sessions to a peer have closed
    virtual runtime::Task<void>
    OnSessionClosed(RouterID remote) = 0;

    /// notifies the upper layer that a link pump finished
    virtual void
    OnPumpDone() = 0;
  };

  struct ILinkLayer
  {
    ILinkLayer(
        std::shared_ptr<KeyManager> keyManager,
        EventLoop_ptr evloop,
        ILinkEventHandler& events,
        runtime::Actor& worker);
    virtual ~ILinkLayer() = default;

    /// get current time via event loop
    llarp_time_t
    Now() const;

    struct SessionLookup
    {
      bool has_session = false;
      std::optional<bool> is_client = std::nullopt;
    };

    struct OutboundMessageItem
    {
      ILinkSession::Message_t message;
      uint16_t priority = 0;
    };

    runtime::Task<bool>
    HasSessionTo(RouterID pk) const;

    runtime::Task<std::optional<bool>>
    SessionIsClient(RouterID pk) const;

    runtime::Task<SessionLookup>
    LookupSession(RouterID pk) const;

    runtime::Task<std::vector<PeerInfo>>
    GetSessions(bool randomize = false, bool isOutbound = false) const;

    void
    UnmapAddr(const SockAddr& addr);

    runtime::Task<void>
    SendTo_LL(const SockAddr& to, std::span<const byte_t> pkt);

    runtime::Task<void>
    SendManyTo_LL(const SockAddr& to, std::span<const std::span<const byte_t>> pkts);

    template <std::ranges::input_range Range>
      requires(
          not std::same_as<std::remove_cvref_t<Range>, std::span<const std::span<const byte_t>>>
          and std::convertible_to<std::ranges::range_reference_t<Range>, std::span<const byte_t>>)
    runtime::Task<void>
    SendManyTo_LL(const SockAddr& to, Range&& pkts)
    {
      if constexpr (
          std::ranges::contiguous_range<Range>
          and std::
              same_as<std::remove_cv_t<std::ranges::range_value_t<Range>>, std::span<const byte_t>>)
      {
        co_await SendManyTo_LL(to, std::span<const std::span<const byte_t>>{pkts});
      }
      else
      {
        std::vector<std::span<const byte_t>> batch;
        if constexpr (std::ranges::sized_range<Range>)
          batch.reserve(std::ranges::size(pkts));
        for (const auto& pkt : pkts)
          batch.emplace_back(pkt);
        co_await SendManyTo_LL(to, std::span<const std::span<const byte_t>>{batch});
      }
    }

    void
    Bind(AbstractRouter* router, SockAddr addr);

    virtual std::shared_ptr<ILinkSession>
    NewOutboundSession(const RouterContact& rc, const AddressInfo& ai) = 0;

    /// fetch a session by the identity pubkey it claims (link actor only)
    std::shared_ptr<ILinkSession>
    FindSessionByPubkey(const RouterID& pk);

    /// fetch a session by remote address (link actor only)
    std::shared_ptr<ILinkSession>
    FindSessionByAddr(const SockAddr& addr);

    virtual runtime::Task<void>
    Pump();

    using RecvBatch_t = std::vector<std::tuple<SockAddr, ILinkSession::Packet_t>>;

    /// suspend until inbound UDP packets arrive and return a batch for one IO cycle
    /// (returns an empty vector on stop)
    runtime::Task<RecvBatch_t>
    RecvFrom();

    virtual runtime::Task<void>
    RunRecvLoop() = 0;

    bool
    PickAddress(const RouterContact& rc, AddressInfo& picked) const;

    runtime::Task<bool>
    TryEstablishTo(RouterContact rc);

    bool
    Start();

    virtual void
    Stop();

    virtual std::string_view
    Name() const = 0;

    runtime::Task<void>
    CloseSessionTo(RouterID remote);

    runtime::Task<void>
    CloseAllAuthedSessions();

    runtime::Task<void>
    CloseAllSessions();

    runtime::Task<void>
    RenegotiateAllSessions();

    runtime::Task<void>
    KeepAliveSessionTo(RouterID remote);

    virtual runtime::Task<ILinkSession::DeliveryStatus>
    SendTo(RouterID remote, ILinkSession::Message_t pkt, uint16_t priority);

    /// enqueue a batch of fire-and-forget messages to remote on this link in one actor hop.
    /// returns an empty vector on success, or the unsent batch if no established session exists.
    virtual runtime::Task<std::vector<OutboundMessageItem>>
    SendBatchNoWait(RouterID remote, std::vector<OutboundMessageItem> batch);

    virtual bool
    GetOurAddressInfo(AddressInfo& addr) const;

    virtual uint16_t
    Rank() const = 0;

    const byte_t*
    TransportPubKey() const;

    const SecretKey&
    RouterEncryptionSecret() const
    {
      return m_RouterEncSecret;
    }

    const SecretKey&
    TransportSecretKey() const;

    bool
    IsCompatable(const llarp::RouterContact& other) const
    {
      const auto us = Name();
      for (const auto& ai : other.addrs)
        if (ai.dialect == us)
          return true;
      return false;
    }

    runtime::Task<bool>
    MapAddr(RouterID pk, ILinkSession* s);

    runtime::Task<void>
    Tick(llarp_time_t now);

    ILinkEventHandler&
    Events() const
    {
      return m_Events;
    }

    runtime::Actor&
    Worker() const
    {
      return m_Worker;
    }

    std::shared_ptr<KeyManager> keyManager;

    bool
    operator<(const ILinkLayer& other) const
    {
      auto rankA = Rank(), rankB = other.Rank();
      auto nameA = Name(), nameB = other.Name();
      return std::tie(rankA, nameA, m_ourAddr) < std::tie(rankB, nameB, other.m_ourAddr);
    }

    /// count the number of sessions that are yet to be fully connected
    runtime::Task<size_t>
    NumberOfPendingSessions() const;

    // Returns the file description of the UDP server, if available.
    std::optional<int>
    GetUDPFD() const;

    // Gets a pointer to the router owning us.
    AbstractRouter*
    Router() const
    {
      return m_Router;
    }

    /// Get the local sock addr we are bound on
    const SockAddr&
    LocalSocketAddr() const
    {
      return m_ourAddr;
    }

    void
    TriggerPump();

    runtime::Actor&
    actor() const
    {
      return m_Actor;
    }

    const EventLoop_ptr&
    Loop() const
    {
      return m_Loop;
    }

   private:
    EventLoop_ptr m_Loop;
    ILinkEventHandler& m_Events;
    runtime::Actor& m_Worker;
    const SecretKey& m_RouterEncSecret;

   protected:
    using Lock_t = util::NullLock;
    using Mutex_t = util::NullMutex;
    bool
    PutSession(const std::shared_ptr<ILinkSession>& s);

    AbstractRouter* m_Router;
    SockAddr m_ourAddr;
    std::shared_ptr<llarp::UDPHandle> m_udp;
    SecretKey m_SecretKey;

    using AuthedLinks = std::unordered_multimap<RouterID, std::shared_ptr<ILinkSession>>;
    using Pending = std::unordered_map<SockAddr, std::shared_ptr<ILinkSession>>;
    mutable DECLARE_LOCK(Mutex_t, m_AuthedLinksMutex, ACQUIRED_BEFORE(m_PendingMutex));
    AuthedLinks m_AuthedLinks GUARDED_BY(m_AuthedLinksMutex);
    mutable DECLARE_LOCK(Mutex_t, m_PendingMutex, ACQUIRED_AFTER(m_AuthedLinksMutex));
    Pending m_Pending GUARDED_BY(m_PendingMutex);
    std::unordered_map<SockAddr, RouterID> m_AuthedAddrs;
    std::unordered_map<SockAddr, llarp_time_t> m_RecentlyClosed;

   private:
    struct RecvWaiter
    {
      ILinkLayer* owner = nullptr;
      std::coroutine_handle<> handle{};

      bool
      await_ready() const noexcept
      {
        return false;
      }

      bool
      await_suspend(std::coroutine_handle<> h);

      void
      await_resume() const noexcept
      {}
    };

    void
    EnqueueRecv(RecvBatch_t batch);

    runtime::Task<void>
    RunScheduledPump();

    runtime::Task<void>
    RunPumpLoop();

    runtime::Task<void>
    RunUDPRecvLoop();

    runtime::Task<void>
    RunTickLoop();

    thread::Queue<RecvBatch_t> m_RecvQueue{256};
    std::atomic<RecvWaiter*> m_RecvWaiter{nullptr};

    std::shared_ptr<EventLoopRepeater> m_TickRepeater;
    std::shared_ptr<EventLoopWakeup> m_Pumper;
    std::atomic<bool> m_PumpScheduled{false};
    std::atomic<bool> m_PumpDirty{false};
    mutable runtime::Actor m_Actor;
  };

  using LinkLayer_ptr = std::shared_ptr<ILinkLayer>;
}  // namespace llarp
