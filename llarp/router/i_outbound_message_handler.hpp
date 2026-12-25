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
  static constexpr size_t MAX_OUTBOUND_QUEUE_SIZE = 8192;
  static constexpr size_t MAX_OUTBOUND_MESSAGES_PER_TICK = 2048;
  /// Per-peer IWP link backlog ceiling (BQL) keeping queueing inside per-path fair queues.
  static constexpr size_t MAX_LINK_INFLIGHT_MESSAGES = 128;
  /// Low-watermark at which a backpressured link session wakes OutboundMessageHandler.
  static constexpr size_t LINK_BACKPRESSURE_LOW_WATER = 96;

  struct IOutboundMessageHandler
  {
    virtual ~IOutboundMessageHandler() = default;

    virtual runtime::Task<SendStatus>
    QueueMessage(const RouterID& remote, const ILinkMessage& msg) = 0;

    virtual runtime::Task<bool>
    QueueMessageNoWait(const RouterID& remote, const ILinkMessage& msg) = 0;

    virtual runtime::Task<bool>
    QueueMessagesNoWait(const RouterID& remote, std::span<const ILinkMessage* const> msgs) = 0;

    virtual runtime::Task<void>
    Pump() = 0;

    virtual runtime::Task<void>
    RemovePath(PathID_t pathid) = 0;
  };
}  // namespace llarp
