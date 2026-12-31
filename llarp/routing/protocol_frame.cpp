#include <llarp/util/alloc.h>
#include <llarp/routing/handler.hpp>
#include <llarp/service/protocol.hpp>
#include <llarp/util/mem.hpp>
#include <llarp/wire_type_helper.hpp>

namespace llarp::service
{
  ProtocolPayload::ProtocolPayload() = default;

  ProtocolPayload::ProtocolPayload(const byte_t* buf, size_t sz)
  {
    if (sz <= MaxSize)
    {
      if (buf)
        _buf.assign(buf, buf + sz);
      else
        _buf.assign(sz, byte_t{0});
    }
  }

  ProtocolPayload::ProtocolPayload(const ProtocolPayload&) = default;
  ProtocolPayload::ProtocolPayload(ProtocolPayload&&) noexcept = default;
  ProtocolPayload&
  ProtocolPayload::operator=(const ProtocolPayload&) = default;
  ProtocolPayload&
  ProtocolPayload::operator=(ProtocolPayload&&) noexcept = default;
  ProtocolPayload::~ProtocolPayload() = default;

  ProtocolPayload&
  ProtocolPayload::operator=(std::span<const byte_t> buf)
  {
    WireTypeHelpers::AssignPayload(*this, buf);
    return *this;
  }

  ProtocolPayload&
  ProtocolPayload::operator=(std::vector<byte_t>&& buf)
  {
    if (buf.size() <= MaxSize)
      _buf = std::move(buf);
    else
      _buf.clear();
    return *this;
  }

  void
  ProtocolPayload::Clear()
  {
    if (not _buf.empty())
    {
      llarp::Zero(_buf);
      _buf.clear();
    }
  }

  const byte_t*
  ProtocolPayload::data() const noexcept
  {
    return WireTypeHelpers::PayloadSpan(*this).data();
  }

  size_t
  ProtocolPayload::size() const noexcept
  {
    return WireTypeHelpers::PayloadSpan(*this).size();
  }

  ProtocolFrame::ProtocolFrame() : MessageHeader{}
  {
    Clear();
  }

  ProtocolFrame::ProtocolFrame(const ProtocolFrame& other)
      : MessageHeader{other}
      , C(other.C)
      , D(other.D)
      , R(other.R)
      , N(other.N)
      , Z(other.Z)
      , F(other.F)
      , T(other.T)
  {
    S = other.S;
    version = other.version;
  }

  ProtocolFrame::ProtocolFrame(ProtocolFrame&& other) noexcept
      : MessageHeader{std::move(other)}
      , C(other.C)
      , D(std::move(other.D))
      , R(other.R)
      , N(other.N)
      , Z(other.Z)
      , F(other.F)
      , T(other.T)
  {}

  ProtocolFrame::~ProtocolFrame() = default;

  void
  ProtocolFrame::Clear()
  {
    Zero(C);
    D.Clear();
    F.Zero();
    T.Zero();
    N.Zero();
    Z.Zero();
    R = 0;
    version = constants::proto_version;
  }

  ProtocolFrame&
  ProtocolFrame::operator=(const ProtocolFrame& other)
  {
    if (this == &other)
      return *this;
    MessageHeader::operator=(other);
    C = other.C;
    D = other.D;
    F = other.F;
    N = other.N;
    Z = other.Z;
    T = other.T;
    R = other.R;
    S = other.S;
    version = other.version;
    return *this;
  }

  ProtocolFrame&
  ProtocolFrame::operator=(ProtocolFrame&& other) noexcept
  {
    if (this == &other)
      return *this;
    MessageHeader::operator=(std::move(other));
    C = other.C;
    D = std::move(other.D);
    F = other.F;
    N = other.N;
    Z = other.Z;
    T = other.T;
    R = other.R;
    return *this;
  }

  size_t
  ProtocolFrame::overhead() const noexcept
  {
    return MessageHeader::header_overhead() + overhead_for(C) + overhead_for(R) + overhead_for(N)
        + overhead_for(F) + overhead_for(T) + overhead_for(Z);
  }

  size_t
  ProtocolFrame::total_size() const noexcept
  {
    using routing::detail::bencode_int_size;
    using routing::detail::bencode_span_size;
    constexpr size_t KeySize = 3;  // "1:<single-char key>"
    size_t sz = 2 + KeySize + 3;   // "d1:A1:H...e"
    if (not IsZero(C))
      sz += KeySize + bencode_span_size(C.size());
    if (D.size() > 0)
      sz += KeySize + bencode_span_size(D.size());
    sz += KeySize + bencode_span_size(F.size());
    if (not N.IsZero())
      sz += KeySize + bencode_span_size(N.size());
    if (R)
      sz += KeySize + bencode_int_size(R);
    if (not T.IsZero())
      sz += KeySize + bencode_span_size(T.size());
    sz += KeySize + bencode_int_size(version);
    sz += KeySize + bencode_span_size(Z.size());
    return sz;
  }

  runtime::Task<bool>
  ProtocolFrame::HandleMessage(routing::IMessageHandler* h, AbstractRouter* /*r*/)
  {
    return h->HandleHiddenServiceFrame(std::move(*this));
  }
}  // namespace llarp::service
