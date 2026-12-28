#include <llarp/util/alloc.h>
#include <llarp/dht/context.hpp>

#include <memory>
#include <llarp/dht/messages/findhopstats.hpp>
#include <llarp/dht/messages/findintro.hpp>
#include <llarp/dht/messages/findrouter.hpp>
#include <llarp/dht/messages/gothopstats.hpp>
#include <llarp/dht/messages/gotintro.hpp>
#include <llarp/dht/messages/gotrouter.hpp>
#include <llarp/dht/messages/pubintro.hpp>
#include <llarp/dht/messages/findname.hpp>
#include <llarp/dht/messages/gotname.hpp>
#include <llarp/serialize.hpp>
#include <llarp/util/logging.hpp>

namespace llarp::dht
{
  static auto logcat = log::Cat("dht");

  namespace
  {
    IMessage::Ptr_t
    decode_message(const Key_t& from, bt_dict_consumer& in, bool relayed)
    {
      auto peek = bt_dict_consumer{in};
      auto [key, type] = peek.next_string();
      if (key != "A" or type.size() != 1)
        return nullptr;

      IMessage::Ptr_t msg;
      switch (type.front())
      {
        case 'N':
          msg = std::make_unique<FindNameMessage>(from, Key_t{}, 0);
          serialize::BEncode::decode(in, static_cast<FindNameMessage&>(*msg));
          break;
        case 'M':
          msg = std::make_unique<GotNameMessage>(from, 0, service::EncryptedName{});
          serialize::BEncode::decode(in, static_cast<GotNameMessage&>(*msg));
          break;
        case 'F':
          msg = std::make_unique<FindIntroMessage>(from, relayed, 0);
          serialize::BEncode::decode(in, static_cast<FindIntroMessage&>(*msg));
          break;
        case 'R':
          if (relayed)
            msg = std::make_unique<RelayedFindRouterMessage>(from);
          else
            msg = std::make_unique<FindRouterMessage>(from);
          serialize::BEncode::decode(in, static_cast<FindRouterMessage&>(*msg));
          break;
        case 'S':
          msg = std::make_unique<GotRouterMessage>(from, relayed);
          serialize::BEncode::decode(in, static_cast<GotRouterMessage&>(*msg));
          break;
        case 'I':
          msg = std::make_unique<PublishIntroMessage>(from, relayed);
          serialize::BEncode::decode(in, static_cast<PublishIntroMessage&>(*msg));
          break;
        case 'G':
          if (relayed)
            msg = std::make_unique<RelayedGotIntroMessage>();
          else
            msg = std::make_unique<GotIntroMessage>(from);
          serialize::BEncode::decode(in, static_cast<GotIntroMessage&>(*msg));
          break;
        case 'H':
          msg = std::make_unique<FindHopStatsMessage>(from);
          serialize::BEncode::decode(in, static_cast<FindHopStatsMessage&>(*msg));
          break;
        case 'Q':
          msg = std::make_unique<GotHopStatsMessage>(from);
          serialize::BEncode::decode(in, static_cast<GotHopStatsMessage&>(*msg));
          break;
        default:
          log::warning(logcat, "unknown dht message type: {}", type.front());
          return nullptr;
      }
      return msg;
    }
  }  // namespace

  IMessage::Ptr_t
  DecodeMesssage(const Key_t& from, std::span<const byte_t> buf, bool relayed)
  {
    try
    {
      bt_dict_consumer in{buf};
      auto msg = decode_message(from, in, relayed);
      if (not msg)
        return nullptr;
      in.consume_end();
      return msg;
    }
    catch (const std::exception& e)
    {
      log::warning(logcat, "failed to decode dht message: {}", e.what());
      return nullptr;
    }
  }

  bool
  DecodeMesssageList(
      Key_t from, std::span<const byte_t> buf, std::vector<IMessage::Ptr_t>& list, bool relayed)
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
        list.emplace_back(std::move(msg));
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

  IMessage::IMessage(const Key_t& from) : From(from)
  {}
}  // namespace llarp::dht
