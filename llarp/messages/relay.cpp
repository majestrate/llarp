#include <llarp/util/alloc.h>
#include <llarp/messages/relay.hpp>

#include <llarp/link/session.hpp>
#include <llarp/path/path_context.hpp>
#include <llarp/router/abstractrouter.hpp>
#include <llarp/util/mem.hpp>

#include <utility>

namespace llarp
{
  namespace
  {
    void
    ZeroTrailingNonceBytes(TunnelNonce& nonce) noexcept
    {
      llarp::Zero(std::span<byte_t>{nonce}.subspan(TUNNEL_NONCE_TRAILING_OFFSET));
    }

    void
    RandomizeRelayNonce(TunnelNonce& Y, uint64_t version)
    {
      if (version >= RELAY_VERSION_ECN)
      {
        Randomize(std::span<byte_t>{Y}.first(TUNNEL_NONCE_TRAILING_OFFSET));
        ZeroTrailingNonceBytes(Y);
      }
      else
      {
        Randomize(Y);
      }
    }
  }  // namespace

  TunnelNonce
  XorTunnelNonce(const TunnelNonce& nonce, const TunnelNonce& mask, uint64_t version) noexcept
  {
    TunnelNonce out = nonce ^ mask;
    ZeroTrailingNonceBytes(out);
    if (IsTunnelECNVersion(version))
      out[TUNNEL_NONCE_FLAGS_INDEX] = CanonicalizeTunnelNonceFlags(nonce[TUNNEL_NONCE_FLAGS_INDEX]);
    return out;
  }

  TunnelNonce
  ReplayFilterNonce(const TunnelNonce& nonce, uint64_t /*version*/) noexcept
  {
    TunnelNonce out = nonce;
    ZeroTrailingNonceBytes(out);
    return out;
  }

  RelayUpstreamMessage::RelayUpstreamMessage() = default;
  RelayUpstreamMessage::RelayUpstreamMessage(const RelayUpstreamMessage&) = default;
  RelayUpstreamMessage::RelayUpstreamMessage(RelayUpstreamMessage&&) noexcept = default;
  RelayUpstreamMessage&
  RelayUpstreamMessage::operator=(const RelayUpstreamMessage&) = default;
  RelayUpstreamMessage&
  RelayUpstreamMessage::operator=(RelayUpstreamMessage&&) noexcept = default;
  RelayUpstreamMessage::~RelayUpstreamMessage() = default;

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
  RelayUpstreamMessage::HandleMessage(AbstractRouter* r)
  {
    auto path = r->pathContext().GetByDownstream(session->GetPubKey(), pathid);
    if (path)
    {
      return path->HandleUpstream(X.TakeBuffer(), Y, r, version);
    }
    return runtime::make_ready_task(true);
  }

  RelayDownstreamMessage::RelayDownstreamMessage() = default;
  RelayDownstreamMessage::RelayDownstreamMessage(const RelayDownstreamMessage&) = default;
  RelayDownstreamMessage::RelayDownstreamMessage(RelayDownstreamMessage&&) noexcept = default;
  RelayDownstreamMessage&
  RelayDownstreamMessage::operator=(const RelayDownstreamMessage&) = default;
  RelayDownstreamMessage&
  RelayDownstreamMessage::operator=(RelayDownstreamMessage&&) noexcept = default;
  RelayDownstreamMessage::~RelayDownstreamMessage() = default;

  void
  RelayDownstreamMessage::Clear()
  {
    pathid.Zero();
    X.Clear();
    Zero(Y);
    version = 0;
  }

  runtime::Task<bool>
  RelayDownstreamMessage::HandleMessage(AbstractRouter* r)
  {
    auto path = r->pathContext().GetByUpstream(session->GetPubKey(), pathid);
    if (path)
    {
      return path->HandleDownstream(X.TakeBuffer(), Y, r, version);
    }
    return runtime::make_ready_task(true);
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

  byte_t
  RelayUpstreamMessage::Flags() const noexcept
  {
    return ExtractTunnelNonceFlags(Y, version);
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

  byte_t
  RelayDownstreamMessage::Flags() const noexcept
  {
    return ExtractTunnelNonceFlags(Y, version);
  }

  void
  Randomize(RelayUpstreamMessage& msg)
  {
    RandomizeRelayNonce(msg.Y, msg.version);
  }

  void
  Randomize(RelayDownstreamMessage& msg)
  {
    RandomizeRelayNonce(msg.Y, msg.version);
  }
}  // namespace llarp
