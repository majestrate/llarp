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
#include <llarp/path/transit_hop.hpp>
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

    struct ParsedRelayFields
    {
      PathID_t pathid{};
      TunnelNonce nonce{};
      std::span<const byte_t> path_span;
      std::span<const byte_t> payload_span;
      std::span<const byte_t> nonce_span;
      uint64_t version = RELAY_VERSION_LEGACY;
      bool canonical_wire = false;
    };

    ParsedRelayFields
    ParseRelayFields(bt_dict_consumer& dict, std::span<const byte_t> full_buf, bool upstream)
    {
      constexpr size_t MaxRelayPayload = MAX_LINK_MSG_SIZE - 128;
      auto [type_key, type_val] = dict.next_string();
      const char expected = upstream ? 'u' : 'd';
      if (type_key != "a" or type_val.size() != 1 or type_val.front() != expected)
        throw bt_deserialize_invalid{"unexpected relay message type"};

      ParsedRelayFields out{};
      {
        auto [key, value] = dict.next_span();
        if (key != "p")
          throw bt_deserialize_invalid{"relay message missing path id"};
        serialize::BEncode::load_fixed(out.pathid, value);
        out.path_span = value;
      }

      bool has_version = false;
      if (not dict.is_finished() and dict.key() == "v")
      {
        out.version = dict.consume_integer<uint64_t>();
        if (out.version != RELAY_VERSION_LEGACY and out.version != RELAY_VERSION_ECN)
          throw bt_deserialize_invalid{"unsupported relay message version"};
        has_version = true;
      }

      {
        auto [key, value] = dict.next_span();
        if (key != "x")
          throw bt_deserialize_invalid{"relay message missing payload"};
        if (value.size() > MaxRelayPayload)
          throw bt_deserialize_invalid{"relay payload too large"};
        out.payload_span = value;
      }

      {
        auto [key, value] = dict.next_span();
        if (key != "y")
          throw bt_deserialize_invalid{"relay message missing nonce"};
        serialize::BEncode::load_fixed(out.nonce, value);
        out.nonce_span = value;
      }

      const bool no_trailing_keys = dict.is_finished();
      dict.finish();

      // Canonical wire framing (matching BEncode::encode) has explicit "v", no extra trailing
      // keys, and "y" immediately preceding the closing 'e'. Only then can intermediate hops
      // mutate p/x/y in-place while preserving exact bencode framing.
      out.canonical_wire = has_version and no_trailing_keys and not full_buf.empty()
          and full_buf.back() == byte_t{'e'}
          and (out.nonce_span.data() + TUNNONCESIZE + 1 == full_buf.data() + full_buf.size());
      return out;
    }

    /// Zero-copy parse of canonical relay upstream ('u') or downstream ('d') link messages
    /// without constructing a full Relay*Message (which avoids fixed-buffer zeroing and extra
    /// copies on the relay transit hot path).
    runtime::Task<bool>
    ParseAndDispatchRelay(
        bt_dict_consumer& dict,
        std::span<const byte_t> full_buf,
        ILinkSession* src,
        AbstractRouter* router,
        bool upstream)
    {
      const auto parsed = ParseRelayFields(dict, full_buf, upstream);
      auto hop = upstream ? router->pathContext().GetByDownstream(src->GetPubKey(), parsed.pathid)
                          : router->pathContext().GetByUpstream(src->GetPubKey(), parsed.pathid);
      if (not hop)
        return runtime::make_ready_task(true);

      std::vector<byte_t> payload(parsed.payload_span.begin(), parsed.payload_span.end());
      if (upstream)
        return hop->HandleUpstream(std::move(payload), parsed.nonce, router, parsed.version);
      return hop->HandleDownstream(std::move(payload), parsed.nonce, router, parsed.version);
    }

    runtime::Task<bool>
    ParseAndDispatchRelayOwned(
        bt_dict_consumer& dict,
        std::vector<byte_t> owned_buf,
        ILinkSession* src,
        AbstractRouter* router,
        bool upstream)
    {
      const std::span<const byte_t> full_buf{owned_buf};
      const auto parsed = ParseRelayFields(dict, full_buf, upstream);
      auto hop = upstream ? router->pathContext().GetByDownstream(src->GetPubKey(), parsed.pathid)
                          : router->pathContext().GetByUpstream(src->GetPubKey(), parsed.pathid);
      if (not hop)
        return runtime::make_ready_task(true);

      if (parsed.canonical_wire)
      {
        if (auto transit = std::dynamic_pointer_cast<path::TransitHop>(hop);
            transit and (not upstream or not transit->IsEndpoint(router->PublicKey())))
        {
          const byte_t* base = owned_buf.data();
          path::IHopHandler::WireOffsets wire{
              .path_offset = static_cast<uint32_t>(parsed.path_span.data() - base),
              .payload_offset = static_cast<uint32_t>(parsed.payload_span.data() - base),
              .payload_size = static_cast<uint32_t>(parsed.payload_span.size()),
              .nonce_offset = static_cast<uint32_t>(parsed.nonce_span.data() - base),
              .valid = true,
          };
          path::IHopHandler::TrafficEvent_t ev{
              .payload = std::move(owned_buf),
              .nonce = parsed.nonce,
              .version = parsed.version,
              .wire = wire,
          };
          if (upstream)
            router->transitWorker().SubmitUpstream(std::move(transit), std::move(ev));
          else
            router->transitWorker().SubmitDownstream(std::move(transit), std::move(ev));
          return runtime::make_ready_task(true);
        }
      }

      std::vector<byte_t> payload(parsed.payload_span.begin(), parsed.payload_span.end());
      if (upstream)
        return hop->HandleUpstream(std::move(payload), parsed.nonce, router, parsed.version);
      return hop->HandleDownstream(std::move(payload), parsed.nonce, router, parsed.version);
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
          return ParseAndDispatchRelay(dict, buf, src, router, true);
        case 'd':
          return ParseAndDispatchRelay(dict, buf, src, router, false);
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

  runtime::Task<bool>
  LinkMessageParser::ProcessFrom(ILinkSession* src, std::vector<byte_t> buf)
  {
    if (!src)
    {
      log::warning(logcat, "no link session");
      return runtime::make_ready_task(false);
    }

    try
    {
      bt_dict_consumer dict{std::span<const byte_t>{buf}};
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
          return ParseAndDispatchRelayOwned(dict, std::move(buf), src, router, true);
        case 'd':
          return ParseAndDispatchRelayOwned(dict, std::move(buf), src, router, false);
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
