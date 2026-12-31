#pragma once

#include <llarp/dht/message_header.hpp>
#include <llarp/dht/messages/findhopstats.hpp>
#include <llarp/dht/messages/findintro.hpp>
#include <llarp/dht/messages/findname.hpp>
#include <llarp/dht/messages/findrouter.hpp>
#include <llarp/dht/messages/gothopstats.hpp>
#include <llarp/dht/messages/gotintro.hpp>
#include <llarp/dht/messages/gotname.hpp>
#include <llarp/dht/messages/gotrouter.hpp>
#include <llarp/dht/messages/pubintro.hpp>
#include <llarp/runtime/task.hpp>

#include <optional>
#include <span>
#include <variant>
#include <vector>

namespace llarp::dht
{
  using MessageVariant = std::variant<
      FindIntroMessage,
      FindRouterMessage,
      FindHopStatsMessage,
      GotHopStatsMessage,
      GotIntroMessage,
      GotRouterMessage,
      PublishIntroMessage,
      FindNameMessage,
      GotNameMessage>;

  struct Message : MessageVariant
  {
    using MessageVariant::MessageVariant;
    using MessageVariant::operator=;
  };

  MessageHeader&
  MessageHeaderOf(Message& msg);

  runtime::Task<bool>
  HandleMessage(
      const FindIntroMessage& msg, struct llarp_dht_context* ctx, std::vector<Message>& replies);

  runtime::Task<bool>
  HandleMessage(
      const FindRouterMessage& msg, struct llarp_dht_context* ctx, std::vector<Message>& replies);

  runtime::Task<bool>
  HandleMessage(
      const FindHopStatsMessage& msg, struct llarp_dht_context* ctx, std::vector<Message>& replies);

  runtime::Task<bool>
  HandleMessage(
      const GotHopStatsMessage& msg, struct llarp_dht_context* ctx, std::vector<Message>& replies);

  runtime::Task<bool>
  HandleMessage(
      const GotIntroMessage& msg, struct llarp_dht_context* ctx, std::vector<Message>& replies);

  runtime::Task<bool>
  HandleMessage(
      const GotRouterMessage& msg, struct llarp_dht_context* ctx, std::vector<Message>& replies);

  runtime::Task<bool>
  HandleMessage(
      const PublishIntroMessage& msg, struct llarp_dht_context* ctx, std::vector<Message>& replies);

  runtime::Task<bool>
  HandleMessage(
      const FindNameMessage& msg, struct llarp_dht_context* ctx, std::vector<Message>& replies);

  runtime::Task<bool>
  HandleMessage(
      const GotNameMessage& msg, struct llarp_dht_context* ctx, std::vector<Message>& replies);

  runtime::Task<bool>
  HandleMessage(const Message& msg, struct llarp_dht_context* dht, std::vector<Message>& replies);

  std::optional<Message>
  DecodeMesssage(const Key_t& from, std::span<const byte_t> buf, bool relayed = false);

  bool
  DecodeMesssageList(
      Key_t from, std::span<const byte_t> buf, std::vector<Message>& dst, bool relayed = false);
}  // namespace llarp::dht
