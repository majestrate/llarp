#include <llarp/util/alloc.h>
#include <llarp/messages/relay.hpp>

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

  RelayPayload::RelayPayload(const RelayPayload&) = default;
  RelayPayload::RelayPayload(RelayPayload&&) noexcept = default;
  RelayPayload&
  RelayPayload::operator=(const RelayPayload&) = default;
  RelayPayload&
  RelayPayload::operator=(RelayPayload&&) noexcept = default;
  RelayPayload::~RelayPayload() = default;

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
  RelayPayload::operator=(std::vector<byte_t>&& buf) noexcept
  {
    if (buf.size() <= MaxSize)
      _buf = std::move(buf);
    else
      _buf.clear();
    return *this;
  }

  std::vector<byte_t>
  RelayPayload::TakeBuffer() noexcept
  {
    return std::exchange(_buf, {});
  }

  void
  RelayPayload::Clear() noexcept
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
