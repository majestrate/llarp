#include <llarp/util/alloc.h>
#include "messages.hpp"

#include <llarp/util/logging.hpp>
#include <algorithm>

namespace llarp::dtls
{
  static auto logcat = log::Cat("dtls-msg");

  std::optional<DialbackAction>
  DialbackActionFromByte(byte_t action)
  {
    switch (action)
    {
      case static_cast<byte_t>(DialbackAction::Challenge):
        return DialbackAction::Challenge;
      case static_cast<byte_t>(DialbackAction::Reply):
        return DialbackAction::Reply;
      case static_cast<byte_t>(DialbackAction::Failure):
        return DialbackAction::Failure;
      default:
        return std::nullopt;
    }
  }

  bool
  DialbackFrame::DecodeAction(std::span<const byte_t>& buf)
  {
    std::span<const byte_t> strbuf;
    if (!bencode_read_string(buf, strbuf) || strbuf.size() != 1)
      return false;
    const auto maybeAction = DialbackActionFromByte(*strbuf.data());
    if (!maybeAction)
      return false;
    action = *maybeAction;
    m_DecodedAction = true;
    return true;
  }

  bool
  DialbackFrame::DecodeChallenge(std::span<const byte_t>& buf)
  {
    std::span<const byte_t> strbuf;
    if (!bencode_read_string(buf, strbuf) || strbuf.size() != challenge.size())
      return false;
    std::copy_n(strbuf.data(), challenge.size(), challenge.data());
    m_DecodedChallenge = true;
    return true;
  }

  bool
  DialbackFrame::DecodeMarker(std::span<const byte_t>& buf, bool& marker, bool& decoded)
  {
    std::span<const byte_t> strbuf;
    if (!bencode_read_string(buf, strbuf))
      return false;
    if (strbuf.size() != 0)
      return false;
    marker = true;
    decoded = true;
    return true;
  }

  bool
  DialbackFrame::DecodeError(std::span<const byte_t>& buf)
  {
    std::span<const byte_t> strbuf;
    if (!bencode_read_string(buf, strbuf))
      return false;
    error.assign(reinterpret_cast<const char*>(strbuf.data()), strbuf.size());
    m_DecodedError = true;
    return true;
  }

  bool
  DialbackFrame::DecodeKey(std::span<const byte_t> key, std::span<const byte_t>& buf)
  {
    if (llarp::span_starts_with(key, "a"))
      return DecodeAction(buf);
    if (llarp::span_starts_with(key, "c"))
      return DecodeChallenge(buf);
    if (llarp::span_starts_with(key, "e"))
      return DecodeError(buf);
    if (llarp::span_starts_with(key, "r"))
      return DecodeMarker(buf, relayMarker, m_DecodedRelayMarker);
    if (llarp::span_starts_with(key, "t"))
    {
      m_DecodedTimestamp = bencode_read_integer(buf, &timestamp);
      return m_DecodedTimestamp;
    }
    if (llarp::span_starts_with(key, "x"))
      return DecodeMarker(buf, xMarker, m_DecodedXMarker);
    if (llarp::span_starts_with(key, "y"))
      return DecodeMarker(buf, yMarker, m_DecodedYMarker);
    if (llarp::span_starts_with(key, "z"))
    {
      m_DecodedSignature = signature.BDecode(buf);
      return m_DecodedSignature;
    }
    log::warning(logcat, "invalid dialback key: {}", static_cast<char>(*key.data()));
    return false;
  }

  bool
  DialbackFrame::Validate() const
  {
    if (!(m_DecodedAction and m_DecodedChallenge and m_DecodedTimestamp and m_DecodedSignature))
      return false;

    switch (action)
    {
      case DialbackAction::Challenge:
        return m_DecodedRelayMarker and m_DecodedXMarker and m_DecodedYMarker and relayMarker
            and xMarker and yMarker and !m_DecodedError;
      case DialbackAction::Reply:
        return !m_DecodedRelayMarker and !m_DecodedXMarker and !m_DecodedYMarker
            and !m_DecodedError;
      case DialbackAction::Failure:
        return !m_DecodedRelayMarker and !m_DecodedXMarker and !m_DecodedYMarker and m_DecodedError
            and !error.empty();
    }

    return false;
  }

  bool
  DialbackFrame::BEncode(std::span<byte_t>& buf) const
  {
    if (!bencode_start_dict(buf))
      return false;

    if (!BEncodeWriteDictString(
            "a", std::string_view{reinterpret_cast<const char*>(&action), 1}, buf))
      return false;

    if (!BEncodeWriteDictEntry("c", challenge, buf))
      return false;

    if (action == DialbackAction::Failure)
    {
      if (!BEncodeWriteDictString("e", error, buf))
        return false;
    }

    if (action == DialbackAction::Challenge)
    {
      if (not(relayMarker and xMarker and yMarker))
        return false;
      static constexpr std::string_view empty{};
      if (!BEncodeWriteDictString("r", empty, buf))
        return false;
      if (!BEncodeWriteDictInt("t", timestamp, buf))
        return false;
      if (!BEncodeWriteDictString("x", empty, buf))
        return false;
      if (!BEncodeWriteDictString("y", empty, buf))
        return false;
    }
    else if (!BEncodeWriteDictInt("t", timestamp, buf))
      return false;

    if (!BEncodeWriteDictEntry("z", signature, buf))
      return false;

    return bencode_end(buf);
  }

  bool
  DialbackFrame::BDecode(std::span<const byte_t>& buf)
  {
    m_DecodedAction = false;
    m_DecodedChallenge = false;
    m_DecodedTimestamp = false;
    m_DecodedSignature = false;
    m_DecodedError = false;
    m_DecodedRelayMarker = false;
    m_DecodedXMarker = false;
    m_DecodedYMarker = false;
    relayMarker = false;
    xMarker = false;
    yMarker = false;
    error.clear();

    if (!bencode_decode_dict(*this, buf))
      return false;

    return Validate();
  }
}  // namespace llarp::dtls
