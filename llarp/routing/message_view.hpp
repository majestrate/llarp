#pragma once

#include <llarp/routing/message_header.hpp>

#include <variant>

namespace llarp::service
{
  struct ProtocolFrame;
}  // namespace llarp::service

namespace llarp::routing
{
  struct PathTransferMessage;
  struct TransferTrafficMessage;
  struct PathLatencyMessage;
  struct DHTMessage;
  struct DataDiscardMessage;
  struct PathConfirmMessage;
  struct ObtainExitMessage;
  struct GrantExitMessage;
  struct RejectExitMessage;
  struct UpdateExitMessage;
  struct UpdateExitVerifyMessage;
  struct CloseExitMessage;
  struct Message;

  struct MessageView
  {
    using Variant_t = std::variant<
        const PathTransferMessage*,
        const TransferTrafficMessage*,
        const service::ProtocolFrame*,
        const PathLatencyMessage*,
        const DHTMessage*,
        const DataDiscardMessage*,
        const PathConfirmMessage*,
        const ObtainExitMessage*,
        const GrantExitMessage*,
        const RejectExitMessage*,
        const UpdateExitMessage*,
        const UpdateExitVerifyMessage*,
        const CloseExitMessage*>;

    Variant_t value;

    MessageView(const PathTransferMessage& msg) noexcept;
    MessageView(const TransferTrafficMessage& msg) noexcept;
    MessageView(const service::ProtocolFrame& msg) noexcept;
    MessageView(const PathLatencyMessage& msg) noexcept;
    MessageView(const DHTMessage& msg) noexcept;
    MessageView(const DataDiscardMessage& msg) noexcept;
    MessageView(const PathConfirmMessage& msg) noexcept;
    MessageView(const ObtainExitMessage& msg) noexcept;
    MessageView(const GrantExitMessage& msg) noexcept;
    MessageView(const RejectExitMessage& msg) noexcept;
    MessageView(const UpdateExitMessage& msg) noexcept;
    MessageView(const UpdateExitVerifyMessage& msg) noexcept;
    MessageView(const CloseExitMessage& msg) noexcept;
    MessageView(const Message& msg);

    const MessageHeader&
    Header() const;

    size_t
    total_size() const noexcept;

    template <typename T>
    const T*
    as() const noexcept
    {
      if (const auto* ptr = std::get_if<const T*>(&value))
        return *ptr;
      return nullptr;
    }
  };
}  // namespace llarp::routing
