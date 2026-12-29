#include <llarp/util/alloc.h>
#include <llarp/messages/relay.hpp>

#include <llarp/path/path_context.hpp>
#include <llarp/router/abstractrouter.hpp>
#include <llarp/util/mem.hpp>

namespace llarp
{
  TunnelNonce
  XorTunnelNonce(const TunnelNonce& nonce, const TunnelNonce& mask, uint64_t version) noexcept
  {
    TunnelNonce out = nonce ^ mask;
    for (size_t i = TUNNEL_NONCE_TRAILING_OFFSET; i < TUNNEL_NONCE_FLAGS_INDEX; ++i)
      out[i] = byte_t{0};
    out[TUNNEL_NONCE_FLAGS_INDEX] = IsTunnelECNVersion(version)
        ? CanonicalizeTunnelNonceFlags(nonce[TUNNEL_NONCE_FLAGS_INDEX])
        : byte_t{0};
    return out;
  }

  TunnelNonce
  ReplayFilterNonce(const TunnelNonce& nonce, uint64_t /*version*/) noexcept
  {
    TunnelNonce out = nonce;
    for (size_t i = TUNNEL_NONCE_TRAILING_OFFSET; i < TUNNONCESIZE; ++i)
      out[i] = byte_t{0};
    return out;
  }

  RelayPayload&
  RelayPayload::operator=(std::span<const byte_t> buf)
  {
    if (buf.size() <= MaxSize)
      _buf.assign(buf.begin(), buf.end());
    else
      _buf.clear();
    return *this;
  }

  RelayPayload&
  RelayPayload::operator=(std::vector<byte_t>&& buf)
  {
    if (buf.size() <= MaxSize)
      _buf = std::move(buf);
    else
      _buf.clear();
    return *this;
  }

  void
  RelayPayload::Clear()
  {
    if (not _buf.empty())
    {
      llarp::Zero(_buf);
      _buf.clear();
    }
  }

  byte_t*
  RelayPayload::data() noexcept
  {
    return _buf.data();
  }

  const byte_t*
  RelayPayload::data() const noexcept
  {
    return _buf.data();
  }

  size_t
  RelayPayload::size() const noexcept
  {
    return _buf.size();
  }

  bool
  RelayPayload::empty() const noexcept
  {
    return _buf.empty();
  }

  byte_t*
  RelayPayload::begin() noexcept
  {
    return _buf.data();
  }

  byte_t*
  RelayPayload::end() noexcept
  {
    return _buf.data() + _buf.size();
  }

  const byte_t*
  RelayPayload::begin() const noexcept
  {
    return _buf.data();
  }

  const byte_t*
  RelayPayload::end() const noexcept
  {
    return _buf.data() + _buf.size();
  }

  std::span<byte_t>
  RelayPayload::Buffer() noexcept
  {
    return _buf;
  }

  void
  RelayUpstreamMessage::Clear()
  {
    Zero(pathid);
    X.Clear();
    Zero(Y);
    version = 0;
    priority = 0;
    encoded.clear();
    encoded_flags_offset = 0;
    encoded_payload_size = 0;
  }

  runtime::Task<bool>
  RelayUpstreamMessage::HandleMessage(AbstractRouter* r) const
  {
    auto path = r->pathContext().GetByDownstream(session->GetPubKey(), pathid);
    if (path)
    {
      std::vector<byte_t> payload(X.data(), X.data() + X.size());
      co_await path->HandleUpstream(std::move(payload), Y, r, version);
    }
    co_return true;
  }

  void
  RelayDownstreamMessage::Clear()
  {
    pathid.Zero();
    X.Clear();
    Zero(Y);
    version = 0;
    encoded.clear();
    encoded_flags_offset = 0;
    encoded_payload_size = 0;
  }

  runtime::Task<bool>
  RelayDownstreamMessage::HandleMessage(AbstractRouter* r) const
  {
    auto path = r->pathContext().GetByUpstream(session->GetPubKey(), pathid);
    if (path)
    {
      std::vector<byte_t> payload(X.data(), X.data() + X.size());
      co_await path->HandleDownstream(std::move(payload), Y, r, version);
    }
    co_return true;
  }

  const char*
  RelayUpstreamMessage::Name() const
  {
    return "RelayUpstream";
  }

  uint16_t
  RelayUpstreamMessage::Priority() const
  {
    return priority;
  }

  const char*
  RelayDownstreamMessage::Name() const
  {
    return "RelayDownstream";
  }

  uint16_t
  RelayDownstreamMessage::Priority() const
  {
    return 0;
  }
}  // namespace llarp
