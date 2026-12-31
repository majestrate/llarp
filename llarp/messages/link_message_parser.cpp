#include <llarp/util/alloc.h>
#include <llarp/messages/link_message_parser.hpp>

#include <llarp/link/session.hpp>
#include <llarp/messages/link_message.hpp>
#include <llarp/router/abstractrouter.hpp>
#include <llarp/serialize.hpp>
#include <llarp/util/logging.hpp>

namespace llarp
{
  static auto logcat = log::Cat("link-layer");

  namespace
  {
    template <typename MsgT>
    void
    decode_into(bt_dict_consumer& dict, ILinkSession* src, std::optional<LinkMessage>& out)
    {
      out.emplace(LinkMessage{std::in_place_type<MsgT>});
      auto& msg = std::get<MsgT>(*out);
      msg.session = src;
      serialize::BEncode::decode(dict, msg);
    }
  }  // namespace

  LinkMessageParser::LinkMessageParser(AbstractRouter* _router) : router(_router)
  {}

  runtime::Task<bool>
  LinkMessageParser::ProcessFrom(ILinkSession* from, std::span<const byte_t> buf)
  {
    std::optional<LinkMessage> owned;
    if (not ParseFrom(from, buf, owned) or not owned)
      co_return false;
    co_return co_await HandleLinkMessage(*owned, router);
  }

  bool
  LinkMessageParser::ParseFrom(
      ILinkSession* src, std::span<const byte_t> buf, std::optional<LinkMessage>& out)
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
          decode_into<LinkIntroMessage>(dict, src, out);
          break;
        case 'd':
          decode_into<RelayDownstreamMessage>(dict, src, out);
          break;
        case 'u':
          decode_into<RelayUpstreamMessage>(dict, src, out);
          break;
        case 'm':
          decode_into<DHTImmediateMessage>(dict, src, out);
          break;
        case 'c':
          decode_into<LR_CommitMessage>(dict, src, out);
          break;
        case 's':
          decode_into<LR_StatusMessage>(dict, src, out);
          break;
        case 'x':
          decode_into<DiscardMessage>(dict, src, out);
          break;
        default:
          return false;
      }
    }
    catch (const std::exception& e)
    {
      out.reset();
      log::warning(logcat, "failed to decode link message: {}", e.what());
      return false;
    }
    return true;
  }
}  // namespace llarp
