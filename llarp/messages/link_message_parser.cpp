#include <llarp/util/alloc.h>
#include <llarp/messages/link_message_parser.hpp>

#include <llarp/router/abstractrouter.hpp>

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
      : router(_router), msg(nullptr), holder(std::make_unique<msg_holder_t>())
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
  LinkMessageParser::ProcessFrom(ILinkSession* from, std::span<const byte_t> buf)
  {
    std::unique_ptr<ILinkMessage> owned;
    {
      util::Lock lock{m_ParserAccess};
      if (not ParseFrom(from, buf, owned))
        co_return false;
    }
    if (not owned)
      co_return false;
    co_return co_await owned->HandleMessage(router);
  }

  bool
  LinkMessageParser::ParseFrom(
      ILinkSession* src, std::span<const byte_t> buf, std::unique_ptr<ILinkMessage>& out)
  {
    if (!src)
    {
      log::warning(logcat, "no link session");
      return false;
    }

    try
    {
      bt_dict_consumer dict{buf};
      auto [key, type] = dict.peek_string();
      if (key != "a" or type.size() != 1)
      {
        log::warning(logcat, "message has no message type");
        return false;
      }
      if (type.front() != 'i' and not src->IsReady())
      {
        log::warning(logcat, "dropping {} before session ready", type);
        return false;
      }
      switch (type.front())
      {
        case 'i':
          holder->i.Clear();
          serialize::BEncode::decode(dict, holder->i);
          out = std::make_unique<LinkIntroMessage>(std::move(holder->i));
          out->session = src;
          break;
        case 'd':
          serialize::BEncode::decode(dict, holder->d);
          out = std::make_unique<RelayDownstreamMessage>(std::move(holder->d));
          out->session = src;
          break;
        case 'u':
          serialize::BEncode::decode(dict, holder->u);
          out = std::make_unique<RelayUpstreamMessage>(std::move(holder->u));
          out->session = src;
          break;
        case 'm':
          holder->m.Clear();
          serialize::BEncode::decode(dict, holder->m);
          out = std::make_unique<DHTImmediateMessage>(std::move(holder->m));
          out->session = src;
          break;
        case 'c':
          serialize::BEncode::decode(dict, holder->c);
          out = std::make_unique<LR_CommitMessage>(std::move(holder->c));
          out->session = src;
          break;
        case 's':
          serialize::BEncode::decode(dict, holder->s);
          out = std::make_unique<LR_StatusMessage>(std::move(holder->s));
          out->session = src;
          break;
        case 'x':
          serialize::BEncode::decode(dict, holder->x);
          out = std::make_unique<DiscardMessage>(std::move(holder->x));
          out->session = src;
          break;
        default:
          return false;
      }
    }
    catch (const std::exception& e)
    {
      log::warning(logcat, "failed to decode link message: {}", e.what());
      Reset();
      return false;
    }
    Reset();
    return true;
  }

  void
  LinkMessageParser::Reset()
  {
    if (msg)
      msg->Clear();
    msg = nullptr;
  }
}  // namespace llarp