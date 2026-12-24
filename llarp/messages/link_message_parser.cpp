#include <llarp/util/alloc.h>
#include <llarp/messages/link_message_parser.hpp>

#include <llarp/link/session.hpp>
#include <llarp/messages/dht_immediate.hpp>
#include <llarp/messages/discard.hpp>
#include <llarp/messages/link_intro.hpp>
#include <llarp/messages/link_message.hpp>
#include <llarp/messages/relay_commit.hpp>
#include <llarp/messages/relay_status.hpp>
#include <llarp/messages/relay.hpp>
#include <llarp/router_contact.hpp>
#include <llarp/serialize.hpp>
#include <llarp/util/buffer.hpp>
#include <llarp/util/logging.hpp>

#include <memory>

namespace llarp
{
  static auto logcat = log::Cat("link-layer");

  struct LinkMessageParser::msg_holder_t
  {
    LinkIntroMessage i;
    RelayDownstreamMessage d;
    RelayUpstreamMessage u;
    DHTImmediateMessage m;
    LR_CommitMessage c;
    LR_StatusMessage s;
    DiscardMessage x;

    msg_holder_t() = default;
  };

  LinkMessageParser::LinkMessageParser(AbstractRouter* _router)
      : router(_router), from(nullptr), msg(nullptr), holder(std::make_unique<msg_holder_t>())
  {}

  LinkMessageParser::~LinkMessageParser() = default;

  runtime::Task<bool>
  LinkMessageParser::MessageDone()
  {
    bool result = false;
    if (msg)
    {
      result = co_await msg->HandleMessage(router);
    }
    Reset();
    co_return result;
  }

  runtime::Task<bool>
  LinkMessageParser::ProcessFrom(ILinkSession* src, std::span<const byte_t> buf)
  {
    if (!src)
    {
      log::warning(logcat, "no link session");
      co_return false;
    }

    // Parse into a coroutine-local parser instance so concurrent coroutines
    // suspended inside HandleMessage cannot clobber shared message storage.
    LinkMessageParser local{router};
    local.from = src;
    try
    {
      bt_dict_consumer dict{buf};
      auto [key, type] = bt_dict_consumer{dict}.next_string();
      if (key != "a" or type.size() != 1)
      {
        log::warning(logcat, "message has no message type");
        co_return false;
      }
      if (type.front() != 'i' and not src->IsReady())
      {
        log::warning(logcat, "dropping {} before session ready", type);
        co_return false;
      }
      switch (type.front())
      {
        case 'i':
          local.msg = &local.holder->i;
          local.holder->i.session = src;
          serialize::BEncode::decode(dict, local.holder->i);
          break;
        case 'd':
          local.msg = &local.holder->d;
          local.holder->d.session = src;
          serialize::BEncode::decode(dict, local.holder->d);
          break;
        case 'u':
          local.msg = &local.holder->u;
          local.holder->u.session = src;
          serialize::BEncode::decode(dict, local.holder->u);
          break;
        case 'm':
          local.msg = &local.holder->m;
          local.holder->m.session = src;
          serialize::BEncode::decode(dict, local.holder->m);
          break;
        case 'c':
          local.msg = &local.holder->c;
          local.holder->c.session = src;
          serialize::BEncode::decode(dict, local.holder->c);
          break;
        case 's':
          local.msg = &local.holder->s;
          local.holder->s.session = src;
          serialize::BEncode::decode(dict, local.holder->s);
          break;
        case 'x':
          local.msg = &local.holder->x;
          local.holder->x.session = src;
          serialize::BEncode::decode(dict, local.holder->x);
          break;
        default:
          co_return false;
      }
    }
    catch (const std::exception& e)
    {
      log::warning(logcat, "failed to decode link message: {}", e.what());
      local.Reset();
      co_return false;
    }
    co_return co_await local.MessageDone();
  }

  void
  LinkMessageParser::Reset()
  {
    if (msg)
      msg->Clear();
    msg = nullptr;
  }
}  // namespace llarp
