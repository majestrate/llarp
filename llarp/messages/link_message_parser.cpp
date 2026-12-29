#include <llarp/util/alloc.h>
#include <llarp/messages/link_message_parser.hpp>

#include <llarp/constants/link_layer.hpp>
#include <llarp/link/session.hpp>
#include <llarp/messages/dht_immediate.hpp>
#include <llarp/messages/discard.hpp>
#include <llarp/messages/link_intro.hpp>
#include <llarp/messages/link_message.hpp>
#include <llarp/messages/relay.hpp>
#include <llarp/messages/relay_commit.hpp>
#include <llarp/messages/relay_status.hpp>
#include <llarp/path/path_context.hpp>
#include <llarp/router/abstractrouter.hpp>
#include <llarp/router_contact.hpp>
#include <llarp/serialize.hpp>
#include <llarp/util/buffer.hpp>
#include <llarp/util/logging.hpp>

#include <memory>

namespace llarp
{
  static auto logcat = log::Cat("link-layer");

  namespace
  {
    template <typename MsgT>
    runtime::Task<bool>
    HandleDecodedLinkMessage(std::unique_ptr<MsgT> msg, AbstractRouter* router)
    {
      const bool result = co_await msg->HandleMessage(router);
      msg->Clear();
      co_return result;
    }

    template <typename MsgT>
    runtime::Task<bool>
    DecodeAndHandleLinkMessage(bt_dict_consumer& dict, ILinkSession* src, AbstractRouter* router)
    {
      auto msg = std::make_unique<MsgT>();
      msg->session = src;
      serialize::BEncode::decode(dict, *msg);
      return HandleDecodedLinkMessage(std::move(msg), router);
    }

    /// Zero-copy parse of canonical relay upstream ('u') or downstream ('d') link messages
    /// without constructing a full Relay*Message (which avoids fixed-buffer zeroing and extra
    /// copies on the relay transit hot path).
    runtime::Task<bool>
    ParseAndDispatchRelay(
        bt_dict_consumer& dict, ILinkSession* src, AbstractRouter* router, bool upstream)
    {
      constexpr size_t MaxRelayPayload = MAX_LINK_MSG_SIZE - 128;
      auto [type_key, type_val] = dict.next_string();
      const char expected = upstream ? 'u' : 'd';
      if (type_key != "a" or type_val.size() != 1 or type_val.front() != expected)
        throw bt_deserialize_invalid{"unexpected relay message type"};

      PathID_t pathid{};
      {
        auto [key, value] = dict.next_span();
        if (key != "p")
          throw bt_deserialize_invalid{"relay message missing path id"};
        serialize::BEncode::load_fixed(pathid, value);
      }

      uint64_t version = RELAY_VERSION_LEGACY;
      if (not dict.is_finished() and dict.key() == "v")
      {
        version = dict.consume_integer<uint64_t>();
        if (version != RELAY_VERSION_LEGACY and version != RELAY_VERSION_ECN)
          throw bt_deserialize_invalid{"unsupported relay message version"};
      }

      std::span<const byte_t> payload_span;
      {
        auto [key, value] = dict.next_span();
        if (key != "x")
          throw bt_deserialize_invalid{"relay message missing payload"};
        if (value.size() > MaxRelayPayload)
          throw bt_deserialize_invalid{"relay payload too large"};
        payload_span = value;
      }

      TunnelNonce nonce{};
      {
        auto [key, value] = dict.next_span();
        if (key != "y")
          throw bt_deserialize_invalid{"relay message missing nonce"};
        serialize::BEncode::load_fixed(nonce, value);
      }

      dict.finish();

      auto hop = upstream ? router->pathContext().GetByDownstream(src->GetPubKey(), pathid)
                          : router->pathContext().GetByUpstream(src->GetPubKey(), pathid);
      if (not hop)
        return runtime::make_ready_task(true);

      std::vector<byte_t> payload(payload_span.begin(), payload_span.end());
      if (upstream)
        return hop->HandleUpstream(std::move(payload), nonce, router, version);
      return hop->HandleDownstream(std::move(payload), nonce, router, version);
    }
  }  // namespace

  LinkMessageParser::LinkMessageParser(AbstractRouter* _router) : router(_router)
  {}

  LinkMessageParser::~LinkMessageParser() = default;

  runtime::Task<bool>
  LinkMessageParser::ProcessFrom(ILinkSession* src, std::span<const byte_t> buf)
  {
    if (!src)
    {
      log::warning(logcat, "no link session");
      return runtime::make_ready_task(false);
    }

    try
    {
      bt_dict_consumer dict{buf};
      auto [key, type] = bt_dict_consumer{dict}.next_string();
      if (key != "a" or type.size() != 1)
      {
        log::warning(logcat, "message has no message type");
        return runtime::make_ready_task(false);
      }
      const char msg_type = type.front();
      if (msg_type != 'i' and not src->IsReady())
      {
        log::warning(logcat, "dropping {} before session ready", type);
        return runtime::make_ready_task(false);
      }
      switch (msg_type)
      {
        case 'u':
          return ParseAndDispatchRelay(dict, src, router, true);
        case 'd':
          return ParseAndDispatchRelay(dict, src, router, false);
        case 'i':
          return DecodeAndHandleLinkMessage<LinkIntroMessage>(dict, src, router);
        case 'm':
          return DecodeAndHandleLinkMessage<DHTImmediateMessage>(dict, src, router);
        case 'c':
          return DecodeAndHandleLinkMessage<LR_CommitMessage>(dict, src, router);
        case 's':
          return DecodeAndHandleLinkMessage<LR_StatusMessage>(dict, src, router);
        case 'x':
          return DecodeAndHandleLinkMessage<DiscardMessage>(dict, src, router);
        default:
          return runtime::make_ready_task(false);
      }
    }
    catch (const std::exception& e)
    {
      log::warning(logcat, "failed to decode link message: {}", e.what());
      return runtime::make_ready_task(false);
    }
  }
}  // namespace llarp
