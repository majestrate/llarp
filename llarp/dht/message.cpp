#include <llarp/util/alloc.h>
#include <llarp/dht/context.hpp>
#include <llarp/dht/message.hpp>
#include <llarp/serialize.hpp>
#include <llarp/util/logging.hpp>

#include <optional>
#include <variant>

namespace llarp::dht
{
  static auto logcat = log::Cat("dht");

  MessageHeader&
  MessageHeaderOf(Message& msg)
  {
    return std::visit(
        [](auto& m) -> MessageHeader& { return m; }, static_cast<MessageVariant&>(msg));
  }

  runtime::Task<bool>
  HandleMessage(const Message& msg, llarp_dht_context* dht, std::vector<Message>& replies)
  {
    return std::visit(
        [dht, &replies](const auto& m) -> runtime::Task<bool> {
          return HandleMessage(m, dht, replies);
        },
        static_cast<const MessageVariant&>(msg));
  }

  namespace
  {
    template <typename MsgT, typename... Args>
    Message
    decode_as(bt_dict_consumer& in, Args&&... args)
    {
      MsgT msg{std::forward<Args>(args)...};
      serialize::BEncode::decode(in, msg);
      return msg;
    }

    std::optional<Message>
    decode_message(const Key_t& from, bt_dict_consumer& in, bool relayed)
    {
      auto peek = bt_dict_consumer{in};
      auto [key, type] = peek.next_string();
      if (key != "A" or type.size() != 1)
        return std::nullopt;

      switch (type.front())
      {
        case 'N':
          return decode_as<FindNameMessage>(in, from, Key_t{}, uint64_t{0});
        case 'M':
          return decode_as<GotNameMessage>(in, from, uint64_t{0}, service::EncryptedName{});
        case 'F':
          return decode_as<FindIntroMessage>(in, from, relayed, uint64_t{0});
        case 'R':
          return decode_as<FindRouterMessage>(in, from, relayed);
        case 'S':
          return decode_as<GotRouterMessage>(in, from, relayed);
        case 'I':
          return decode_as<PublishIntroMessage>(in, from, relayed);
        case 'G':
          return decode_as<GotIntroMessage>(in, relayed ? Key_t{} : from, relayed);
        case 'H':
          return decode_as<FindHopStatsMessage>(in, from);
        case 'Q':
          return decode_as<GotHopStatsMessage>(in, from);
        default:
          log::warning(logcat, "unknown dht message type: {}", type.front());
          return std::nullopt;
      }
    }
  }  // namespace

  std::optional<Message>
  DecodeMesssage(const Key_t& from, std::span<const byte_t> buf, bool relayed)
  {
    try
    {
      bt_dict_consumer in{buf};
      auto msg = decode_message(from, in, relayed);
      if (not msg)
        return std::nullopt;
      in.consume_end();
      return msg;
    }
    catch (const std::exception& e)
    {
      log::warning(logcat, "failed to decode dht message: {}", e.what());
      return std::nullopt;
    }
  }

  bool
  DecodeMesssageList(
      Key_t from, std::span<const byte_t> buf, std::vector<Message>& list, bool relayed)
  {
    try
    {
      bt_list_consumer in{buf};
      while (not in.is_finished())
      {
        auto nested = in.consume_dict_consumer();
        auto msg = decode_message(from, nested, relayed);
        if (not msg)
          return false;
        nested.consume_end();
        list.emplace_back(std::move(*msg));
      }
      in.consume_end();
      return true;
    }
    catch (const std::exception& e)
    {
      log::warning(logcat, "failed to decode dht message list: {}", e.what());
      return false;
    }
  }
}  // namespace llarp::dht
