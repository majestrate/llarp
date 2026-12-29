#pragma once

#include <llarp/crypto/types.hpp>
#include <llarp/net/net.hpp>
#include <llarp/ev/ev.hpp>
#include <llarp/router_contact.hpp>
#include <llarp/runtime/task.hpp>
#include <llarp/util/types.hpp>

#include <coroutine>
#include <functional>
#include <utility>

namespace llarp
{
  struct LinkIntroMessage;
  struct ILinkMessage;
  struct ILinkLayer;

  struct SessionStats
  {
    // rate
    uint64_t currentRateRX = 0;
    uint64_t currentRateTX = 0;

    uint64_t totalPacketsRX = 0;

    uint64_t totalAckedTX = 0;
    /// Dropped outbound messages / TX work items.
    uint64_t totalDroppedTX = 0;
    /// Dropped inbound messages / RX work items.
    uint64_t totalDroppedRX = 0;
    /// Dropped outbound UDP packets (e.g. sendmmsg error or TX queue overflow).
    uint64_t totalDroppedTXPackets = 0;
    /// Dropped inbound UDP packets (e.g. decrypt/plaintext queue overflow).
    uint64_t totalDroppedRXPackets = 0;
    uint64_t totalInFlightTX = 0;
    uint64_t totalRetransmitsTX = 0;
  };

  struct ILinkSession
  {
    virtual ~ILinkSession() = default;

    /// delivery status of a message
    enum class DeliveryStatus
    {
      eDeliverySuccess = 0,
      eDeliveryDropped = 1,
      eDeliveryTimeout = 2
    };

    /// hook for utp for when we have established a connection
    virtual void
    OnLinkEstablished(ILinkLayer*);

    /// called during pumping
    virtual runtime::Task<void>
    Pump() = 0;

    /// called every timer tick
    virtual runtime::Task<void> Tick(llarp_time_t) = 0;

    /// intrusive delivery waiter for coroutine SendMessageBuffer
    struct DeliveryWaiter
    {
      std::coroutine_handle<> handle{};
      DeliveryStatus status{DeliveryStatus::eDeliveryDropped};

      void
      Resolve(DeliveryStatus st);
    };

    using Packet_t = std::vector<byte_t>;
    using Message_t = std::vector<byte_t>;

    /// Zero-copy slice of an owned inbound link message buffer (e.g., single-fragment XMIT
    /// payload inside the decrypted UDP packet buffer, avoiding an extra allocation and memcpy).
    struct MessageSlice
    {
      Message_t data;
      size_t offset = 0;
      size_t length = 0;

      MessageSlice() = default;
      explicit MessageSlice(Message_t&& buf) noexcept;
      MessageSlice(Message_t&& buf, size_t off, size_t len) noexcept;
      MessageSlice(const MessageSlice&);
      MessageSlice(MessageSlice&&) noexcept;
      MessageSlice&
      operator=(const MessageSlice&);
      MessageSlice&
      operator=(MessageSlice&&) noexcept;
      ~MessageSlice();

      std::span<const byte_t>
      Span() const noexcept;
    };

    /// send a message buffer to the remote endpoint
    virtual runtime::Task<DeliveryStatus>
    SendMessageBuffer(Message_t msg, uint16_t priority = 0) = 0;

    /// enqueue a message buffer without awaiting delivery confirmation (link actor only).
    /// returns true if handled (queued or dropped internally), false if unimplemented and caller
    /// should fall back to SendMessageBuffer (leaving msg untouched).
    virtual bool
    QueueMessageBuffer(Message_t& msg, uint16_t priority = 0);

    /// flush any pending outbound hashing/work after one or more QueueMessageBuffer calls.
    virtual void
    FlushQueuedMessages();

    /// start the connection
    virtual runtime::Task<void>
    Start() = 0;

    virtual runtime::Task<void>
    Close() = 0;

    /// recv packet on low layer
    /// not used by utp
    virtual runtime::Task<bool> Recv_LL(Packet_t);

    /// send a keepalive to the remote endpoint
    virtual runtime::Task<bool>
    SendKeepAlive() = 0;

    /// return true if we are established
    virtual bool
    IsEstablished() const = 0;

    /// return true if the session identity is bound and ready for link messages
    virtual bool
    IsReady() const
    {
      return IsEstablished();
    }

    /// return true if this session has timed out
    virtual bool
    TimedOut(llarp_time_t now) const = 0;

    /// get remote public identity key
    virtual PubKey
    GetPubKey() const = 0;

    /// is an inbound session or not
    virtual bool
    IsInbound() const = 0;

    /// get remote address
    virtual const SockAddr&
    GetRemoteEndpoint() const = 0;

    // get remote rc
    virtual RouterContact
    GetRemoteRC() const = 0;

    /// is this session a session to a relay?
    bool
    IsRelay() const;

    /// handle a valid LIM
    virtual runtime::Task<bool>
    HandleLIM(const LinkIntroMessage& msg);

    /// send queue current backlog (thread-safe)
    virtual size_t
    SendQueueBacklog() const = 0;

    /// mark that an upper-layer scheduler deferred data due to link backlog so this session
    /// wakes Router::TriggerPump() once backlog drains below LINK_BACKPRESSURE_LOW_WATER.
    virtual void
    MarkBackpressured() noexcept;

    virtual void
    ClearBackpressured() noexcept;

    /// get parent link layer
    virtual ILinkLayer*
    GetLinkLayer() const = 0;

    /// renegotiate session when we have a new RC locally
    virtual runtime::Task<bool>
    RenegotiateSession() = 0;

    /// return true if we should send an explicit keepalive message
    virtual bool
    ShouldPing() const = 0;

    /// return the current stats for this session
    virtual SessionStats
    GetSessionStats() const = 0;

    virtual runtime::Task<void>
    HandlePlaintext() = 0;
  };
}  // namespace llarp
