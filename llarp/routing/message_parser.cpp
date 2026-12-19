#include <llarp/util/alloc.h>
#include "message_parser.hpp"

#include <llarp/exit/exit_messages.hpp>
#include <llarp/messages/discard.hpp>
#include <llarp/path/path_types.hpp>
#include "dht_message.hpp"
#include "path_confirm_message.hpp"
#include "path_latency_message.hpp"
#include "path_transfer_message.hpp"
#include "transfer_traffic_message.hpp"
#include <llarp/util/mem.hpp>

namespace llarp::routing
{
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

  bool
  InboundMessageParser::operator()(
      std::span<const byte_t>& buffer, const std::span<const byte_t>* key)
  {
    if (key == nullptr && firstKey)
    {
      // empty dict
      return false;
    }
    if (!key)
      return true;
    if (firstKey)
    {
      std::span<const byte_t> strbuf;
      if (!(llarp::span_starts_with(*key, "A")))
        return false;
      if (!bencode_read_string(buffer, strbuf))
        return false;
      if (strbuf.size() != 1)
        return false;
      ourKey = *strbuf.data();
      LogDebug("routing message '", std::string{ourKey, 1}, "'");
      switch (ourKey)
      {
        case 'D':
          msg = &m_Holder->D;
          break;
        case 'L':
          msg = &m_Holder->L;
          break;
        case 'M':
          msg = &m_Holder->M;
          break;
        case 'P':
          msg = &m_Holder->P;
          break;
        case 'T':
          msg = &m_Holder->T;
          break;
        case 'H':
          msg = &m_Holder->H;
          break;
        case 'I':
          msg = &m_Holder->I;
          break;
        case 'G':
          msg = &m_Holder->G;
          break;
        case 'J':
          msg = &m_Holder->J;
          break;
        case 'O':
          msg = &m_Holder->O;
          break;
        case 'U':
          msg = &m_Holder->U;
          break;
        case 'C':
          msg = &m_Holder->C;
          break;
        default:
          llarp::LogError("invalid routing message id: ", *strbuf.data());
      }
      if (msg)
        msg->version = version;
      firstKey = false;
      return msg != nullptr;
    }

    return msg->DecodeKey(*key, buffer);
  }

  runtime::Task<bool>
  InboundMessageParser::ParseMessageBuffer(
      std::span<const byte_t> buf, IMessageHandler* h, const PathID_t& from, AbstractRouter* r)
  {
    // Parse into a coroutine-local parser instance so concurrent coroutines
    // suspended inside HandleMessage cannot clobber shared message storage.
    InboundMessageParser local;
    bool result = false;
    local.msg = nullptr;
    local.firstKey = true;
    uint64_t v = 0;
    if (BEncodeSeekDictVersion(v, buf, 'V'))
    {
      local.version = v;
    }
    if (bencode_read_dict(local, buf))
    {
      local.msg->from = from;
      LogDebug("handle routing message ", local.msg->S, " from ", from.ToHex());
      result = co_await local.msg->HandleMessage(h, r);
      if (!result)
      {
        llarp::LogWarn("Failed to handle inbound routing message ", local.ourKey);
      }
    }
    else
    {
      llarp::LogError("read dict failed in routing layer");
    }
    if (local.msg)
      local.msg->Clear();
    local.msg = nullptr;
    local.version = 0;
    co_return result;
  }
}  // namespace llarp::routing
