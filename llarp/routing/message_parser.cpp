#include <llarp/util/alloc.h>
#include <llarp/routing/message_parser.hpp>

#include <llarp/exit/exit_messages.hpp>
#include <llarp/messages/discard.hpp>
#include <llarp/path/path_types.hpp>
#include <llarp/serialize.hpp>
#include <llarp/routing/dht_message.hpp>
#include <llarp/routing/path_confirm_message.hpp>
#include <llarp/routing/path_latency_message.hpp>
#include <llarp/routing/path_transfer_message.hpp>
#include <llarp/routing/transfer_traffic_message.hpp>
#include <llarp/util/logging.hpp>

#include <optional>

namespace llarp::routing
{
  static auto logcat = log::Cat("routing");

  namespace
  {
    template <typename MsgT>
    runtime::Task<bool>
    DecodeAndHandle(
        bt_dict_consumer& dict,
        IMessageHandler* h,
        const PathID_t& from,
        AbstractRouter* r,
        char msgType,
        byte_t tunnel_flags)
    {
      MsgT msg{};
      try
      {
        serialize::BEncode::decode(dict, msg);
      }
      catch (const std::exception& e)
      {
        log::error(logcat, "failed to decode routing message: {}", e.what());
        co_return false;
      }

      msg.from = from;
      msg.tunnel_flags = tunnel_flags;
      log::debug(logcat, "handle routing message {} from {}", msg.S, from.ToHex());
      const bool result = co_await msg.HandleMessage(h, r);
      if (not result)
      {
        log::warning(logcat, "Failed to handle inbound routing message {}", msgType);
      }
      co_return result;
    }
  }  // namespace

  InboundMessageParser::InboundMessageParser() = default;

  InboundMessageParser::~InboundMessageParser() = default;

  runtime::Task<bool>
  InboundMessageParser::ParseMessageBuffer(
      std::span<const byte_t> buf,
      IMessageHandler* h,
      const PathID_t& from,
      AbstractRouter* r,
      byte_t tunnel_flags)
  {
    std::optional<bt_dict_consumer> dict;
    char msgType = '\0';

    try
    {
      dict.emplace(buf);
      auto [key, type] = bt_dict_consumer{*dict}.next_string();
      if (key != "A" or type.size() != 1)
      {
        log::error(logcat, "invalid routing message header");
        co_return false;
      }
      msgType = type.front();
      log::debug(logcat, "routing message '{}'", msgType);
    }
    catch (const std::exception& e)
    {
      log::error(logcat, "failed to decode routing message: {}", e.what());
      co_return false;
    }

    switch (msgType)
    {
      case 'H':
        co_return co_await DecodeAndHandle<service::ProtocolFrame>(
            *dict, h, from, r, msgType, tunnel_flags);
      case 'T':
        co_return co_await DecodeAndHandle<PathTransferMessage>(
            *dict, h, from, r, msgType, tunnel_flags);
      case 'I':
        co_return co_await DecodeAndHandle<TransferTrafficMessage>(
            *dict, h, from, r, msgType, tunnel_flags);
      case 'L':
        co_return co_await DecodeAndHandle<PathLatencyMessage>(
            *dict, h, from, r, msgType, tunnel_flags);
      case 'M':
        co_return co_await DecodeAndHandle<DHTMessage>(*dict, h, from, r, msgType, tunnel_flags);
      case 'P':
        co_return co_await DecodeAndHandle<PathConfirmMessage>(
            *dict, h, from, r, msgType, tunnel_flags);
      case 'D':
        co_return co_await DecodeAndHandle<DataDiscardMessage>(
            *dict, h, from, r, msgType, tunnel_flags);
      case 'G':
        co_return co_await DecodeAndHandle<GrantExitMessage>(
            *dict, h, from, r, msgType, tunnel_flags);
      case 'J':
        co_return co_await DecodeAndHandle<RejectExitMessage>(
            *dict, h, from, r, msgType, tunnel_flags);
      case 'O':
        co_return co_await DecodeAndHandle<ObtainExitMessage>(
            *dict, h, from, r, msgType, tunnel_flags);
      case 'U':
        co_return co_await DecodeAndHandle<UpdateExitMessage>(
            *dict, h, from, r, msgType, tunnel_flags);
      case 'V':
        co_return co_await DecodeAndHandle<UpdateExitVerifyMessage>(
            *dict, h, from, r, msgType, tunnel_flags);
      case 'C':
        co_return co_await DecodeAndHandle<CloseExitMessage>(
            *dict, h, from, r, msgType, tunnel_flags);
      default:
        log::error(logcat, "invalid routing message id: {}", msgType);
        co_return false;
    }
  }
}  // namespace llarp::routing
