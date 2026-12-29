#pragma once
#include <llarp/path/path_types.hpp>
#include <llarp/runtime/task.hpp>
#include <functional>
#include <span>
#include <string_view>

namespace llarp
{
  enum class SendStatus
  {
    Success,
    Timeout,
    NoLink,
    InvalidRouter,
    RouterNotFound,
    Congestion
  };

  inline constexpr std::string_view
  SendStatusToString(SendStatus status)
  {
    switch (status)
    {
      case SendStatus::Success:
        return "Success";
      case SendStatus::Timeout:
        return "Timeout";
      case SendStatus::NoLink:
        return "NoLink";
      case SendStatus::InvalidRouter:
        return "InvalidRouter";
      case SendStatus::RouterNotFound:
        return "RouterNotFound";
      case SendStatus::Congestion:
        return "Congestion";
    }
    return "Unknown";
  }

  struct ILinkMessage;
  struct RouterID;

  static constexpr size_t MAX_PATH_QUEUE_SIZE = 512;
  static constexpr size_t MAX_PENDING_SESSION_QUEUE_SIZE = MAX_PATH_QUEUE_SIZE;
  static constexpr size_t MAX_OUTBOUND_QUEUE_SIZE = 8192;
  static constexpr size_t MAX_OUTBOUND_MESSAGES_PER_TICK = 2048;
  /// Per-peer IWP link backlog ceiling (BQL) keeping queueing inside per-path fair queues.
  static constexpr size_t MAX_LINK_INFLIGHT_MESSAGES = 128;
  /// Low-watermark at which a backpressured link session wakes OutboundMessageHandler.
  static constexpr size_t LINK_BACKPRESSURE_LOW_WATER = 96;
  /// Soft per-peer BQL ceiling for over-share paths under multi-path contention; kept strictly
  /// above LINK_BACKPRESSURE_LOW_WATER to preserve drain-wakeup hysteresis while leaving headroom
  /// below MAX_LINK_INFLIGHT_MESSAGES for under-share siblings and ACKs.
  static constexpr size_t MAX_LINK_INFLIGHT_OVERSHARE = 112;
  /// Extra per-peer BQL headroom reserved for RELAY_ACK_PRIORITY control/ACK frames so bulk
  /// congestion cannot head-of-line block return TCP ACKs.
  static constexpr size_t MAX_LINK_INFLIGHT_ACK_HEADROOM = 32;
  /// Extra per-peer BQL headroom allowing under-share paths to make immediate forward progress
  /// when an aggressive sibling path has saturated the bulk BQL ceiling.
  static constexpr size_t MAX_LINK_INFLIGHT_UNDERSHARE_HEADROOM = 16;
  /// Per-tick message reserve above bulk BQL for an under-share path.
  static constexpr size_t MIN_PATH_BQL_RESERVE = 4;
  /// Byte quantum granted per path per Deficit Round-Robin (DRR) turn.
  static constexpr size_t DRR_QUANTUM_BYTES = 2048;
  /// Encoded link-message byte ceiling under which a relay message is treated as a small
  /// ACK/control-sized frame protected from CoDel head-drops.
  static constexpr size_t SMALL_CONTROL_MESSAGE_BYTES = 768;
  /// Sojourn ceiling above which CoDel falls back from ECN CE marking to hard-dropping even
  /// for ECN-capable v1 relay frames (2.5x CoDel's 100ms interval / 25x target, letting
  /// legitimate multi-hop RTT bursts mark CE while still hard-dropping unresponsive flows).
  static constexpr std::chrono::milliseconds CODEL_ECN_DROP_CEILING{250};

  struct OutboundQueueStats
  {
    uint64_t queued = 0;
    uint64_t dropped = 0;
    uint64_t tailDropped = 0;
    uint64_t codelDropped = 0;
    uint64_t codelEcnMarked = 0;
    uint64_t codelEcnEmitted = 0;
    uint64_t codelEcnSuppressed = 0;
    uint64_t sent = 0;
    uint64_t backpressureStalls = 0;
    uint64_t smallPacketProtected = 0;
    uint32_t queueWatermark = 0;
    uint32_t perTickMax = 0;
    uint32_t numTicks = 0;
  };

  struct PreEncodedMessage
  {
    std::vector<byte_t> message;
    PathID_t pathid{};
    uint64_t flowKey = 0;
    uint16_t priority = 0;
    uint32_t tunnelFlagsOffset = 0;
  };

  struct IOutboundMessageHandler
  {
    virtual ~IOutboundMessageHandler() = default;

    virtual runtime::Task<SendStatus>
    QueueMessage(const RouterID& remote, const ILinkMessage& msg) = 0;

    virtual runtime::Task<bool>
    QueueMessageNoWait(const RouterID& remote, const ILinkMessage& msg) = 0;

    virtual runtime::Task<bool>
    QueueMessagesNoWait(const RouterID& remote, std::span<const ILinkMessage* const> msgs) = 0;

    virtual runtime::Task<bool>
    QueuePreEncodedMessagesNoWait(
        const RouterID& /*remote*/, std::vector<PreEncodedMessage> /*msgs*/)
    {
      return runtime::make_ready_task(false);
    }

    virtual runtime::Task<void>
    Pump() = 0;

    virtual void
    TriggerPump()
    {}

    virtual runtime::Task<void>
    RemovePath(PathID_t pathid) = 0;

    virtual OutboundQueueStats
    GetQueueStats() const
    {
      return {};
    }
  };
}  // namespace llarp
