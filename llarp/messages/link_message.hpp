#pragma once

#include <llarp/messages/dht_immediate.hpp>
#include <llarp/messages/discard.hpp>
#include <llarp/messages/link_intro.hpp>
#include <llarp/messages/link_message_header.hpp>
#include <llarp/messages/link_message_view.hpp>
#include <llarp/messages/relay.hpp>
#include <llarp/messages/relay_commit.hpp>
#include <llarp/messages/relay_status.hpp>
#include <llarp/runtime/task.hpp>

#include <variant>

namespace llarp
{
  struct AbstractRouter;

  using LinkMessageVariant = std::variant<
      RelayUpstreamMessage,
      RelayDownstreamMessage,
      LR_CommitMessage,
      LR_StatusMessage,
      DHTImmediateMessage,
      LinkIntroMessage,
      DiscardMessage>;

  struct LinkMessage : LinkMessageVariant
  {
    using LinkMessageVariant::LinkMessageVariant;
    using LinkMessageVariant::operator=;
  };

  runtime::Task<bool>
  HandleLinkMessage(LinkMessage& msg, AbstractRouter* router);
}  // namespace llarp
