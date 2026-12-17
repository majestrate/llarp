#pragma once
#include <llarp/path/path_types.hpp>
#include <functional>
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

  using SendStatusHandler = std::function<void(SendStatus)>;

  static const size_t MAX_PATH_QUEUE_SIZE = 100;
  static const size_t MAX_OUTBOUND_QUEUE_SIZE = 1000;
  static const size_t MAX_OUTBOUND_MESSAGES_PER_TICK = 500;

  struct IOutboundMessageHandler
  {
    virtual ~IOutboundMessageHandler() = default;

    virtual bool
    QueueMessage(const RouterID& remote, const ILinkMessage& msg, SendStatusHandler callback) = 0;

    virtual void
    Pump() = 0;

    virtual void
    RemovePath(const PathID_t& pathid) = 0;
  };

}  // namespace llarp
