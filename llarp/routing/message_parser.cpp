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

namespace llarp::routing
{
  static auto logcat = log::Cat("routing");

  struct InboundMessageParser::MessageHolder
  {
    DataDiscardMessage D;
    PathLatencyMessage L;
    DHTMessage M;
    PathConfirmMessage P;
    PathTransferMessage T;
    service::ProtocolFrame H;
    TransferTrafficMessage I;
    GrantExitMessage G;
    RejectExitMessage J;
    ObtainExitMessage O;
    UpdateExitMessage U;
    CloseExitMessage C;
  };

  InboundMessageParser::InboundMessageParser() : m_Holder(std::make_unique<MessageHolder>())
  {}

  InboundMessageParser::~InboundMessageParser() = default;

  runtime::Task<bool>
  InboundMessageParser::ParseMessageBuffer(
      std::span<const byte_t> buf, IMessageHandler* h, const PathID_t& from, AbstractRouter* r)
  {
    // Parse into a coroutine-local holder so concurrent coroutines
    // suspended inside HandleMessage cannot clobber shared message storage.
    MessageHolder holder{};
    IMessage* msg = nullptr;
    char msgType = '\0';

    try
    {
      bt_dict_consumer dict{buf};
      auto [key, type] = bt_dict_consumer{dict}.next_string();
      if (key != "A" or type.size() != 1)
      {
        log::error(logcat, "invalid routing message header");
        co_return false;
      }
      msgType = type.front();
      log::debug(logcat, "routing message '{}'", msgType);
      switch (msgType)
      {
        case 'D':
          msg = &holder.D;
          serialize::BEncode::decode(dict, holder.D);
          break;
        case 'L':
          msg = &holder.L;
          serialize::BEncode::decode(dict, holder.L);
          break;
        case 'M':
          msg = &holder.M;
          serialize::BEncode::decode(dict, holder.M);
          break;
        case 'P':
          msg = &holder.P;
          serialize::BEncode::decode(dict, holder.P);
          break;
        case 'T':
          msg = &holder.T;
          serialize::BEncode::decode(dict, holder.T);
          break;
        case 'H':
          msg = &holder.H;
          serialize::BEncode::decode(dict, holder.H);
          break;
        case 'I':
          msg = &holder.I;
          serialize::BEncode::decode(dict, holder.I);
          break;
        case 'G':
          msg = &holder.G;
          serialize::BEncode::decode(dict, holder.G);
          break;
        case 'J':
          msg = &holder.J;
          serialize::BEncode::decode(dict, holder.J);
          break;
        case 'O':
          msg = &holder.O;
          serialize::BEncode::decode(dict, holder.O);
          break;
        case 'U':
          msg = &holder.U;
          serialize::BEncode::decode(dict, holder.U);
          break;
        case 'C':
          msg = &holder.C;
          serialize::BEncode::decode(dict, holder.C);
          break;
        default:
          log::error(logcat, "invalid routing message id: {}", msgType);
          co_return false;
      }
    }
    catch (const std::exception& e)
    {
      log::error(logcat, "failed to decode routing message: {}", e.what());
      co_return false;
    }

    msg->from = from;
    log::debug(logcat, "handle routing message {} from {}", msg->S, from.ToHex());
    const bool result = co_await msg->HandleMessage(h, r);
    if (not result)
    {
      log::warning(logcat, "Failed to handle inbound routing message {}", msgType);
    }
    msg->Clear();
    co_return result;
  }
}  // namespace llarp::routing
