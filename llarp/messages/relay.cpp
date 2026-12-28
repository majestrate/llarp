#include <llarp/util/alloc.h>
#include <llarp/messages/relay.hpp>

#include <llarp/path/path_context.hpp>
#include <llarp/router/abstractrouter.hpp>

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

  void
  RelayUpstreamMessage::Clear()
  {
    Zero(pathid);
    X.Clear();
    Zero(Y);
    version = 0;
    priority = 0;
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
