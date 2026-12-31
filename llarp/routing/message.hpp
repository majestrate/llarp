#pragma once

#include <llarp/exit/exit_messages.hpp>
#include <llarp/messages/discard.hpp>
#include <llarp/routing/dht_message.hpp>
#include <llarp/routing/message_header.hpp>
#include <llarp/routing/message_view.hpp>
#include <llarp/routing/path_confirm_message.hpp>
#include <llarp/routing/path_latency_message.hpp>
#include <llarp/routing/path_transfer_message.hpp>
#include <llarp/routing/transfer_traffic_message.hpp>
#include <llarp/service/protocol.hpp>

#include <variant>

namespace llarp::routing
{
  using MessageVariant = std::variant<
      PathTransferMessage,
      TransferTrafficMessage,
      service::ProtocolFrame,
      PathLatencyMessage,
      DHTMessage,
      DataDiscardMessage,
      PathConfirmMessage,
      ObtainExitMessage,
      GrantExitMessage,
      RejectExitMessage,
      UpdateExitMessage,
      UpdateExitVerifyMessage,
      CloseExitMessage>;

  struct Message : MessageVariant
  {
    using MessageVariant::MessageVariant;
    using MessageVariant::operator=;
  };
}  // namespace llarp::routing
