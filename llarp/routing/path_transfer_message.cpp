#include <llarp/util/alloc.h>
#include <llarp/routing/path_transfer_message.hpp>

#include <llarp/routing/handler.hpp>
#include <llarp/util/buffer.hpp>

namespace llarp::routing
{
  runtime::Task<bool>
  PathTransferMessage::HandleMessage(IMessageHandler* h, AbstractRouter* r)
  {
    return h->HandlePathTransferMessage(*this, r);
  }

  size_t
  PathTransferMessage::overhead() const noexcept
  {
    return MessageHeader::header_overhead() + overhead_for(P) + overhead_for(T) + overhead_for(Y);
  }

  size_t
  PathTransferMessage::total_size() const noexcept
  {
    using detail::bencode_int_size;
    using detail::bencode_span_size;
    // Matches BEncode::encode(bt_dict_producer&, const routing::PathTransferMessage&):
    // 'd' + "1:A1:T" + P + S + T(nested dict) + V + Y + 'e'
    constexpr size_t KeySize = 3;  // "1:<single-char key>"
    return 2 + KeySize + 3 + (KeySize + bencode_span_size(P.size()))
        + (KeySize + bencode_int_size(S)) + (KeySize + T.total_size())
        + (KeySize + bencode_int_size(llarp::constants::proto_version))
        + (KeySize + bencode_span_size(Y.size()));
  }

  PathTransferMessage::PathTransferMessage(const service::ProtocolFrame& f, const PathID_t& p)
      : P(p), T(f)
  {
    Randomize(Y);
  }

  PathTransferMessage::PathTransferMessage(service::ProtocolFrame&& f, const PathID_t& p)
      : P(p), T(std::move(f))
  {
    Randomize(Y);
  }

  PathTransferMessage::PathTransferMessage(const PathTransferMessage&) = default;
  PathTransferMessage::PathTransferMessage(PathTransferMessage&&) noexcept = default;
  PathTransferMessage&
  PathTransferMessage::operator=(const PathTransferMessage&) = default;
  PathTransferMessage&
  PathTransferMessage::operator=(PathTransferMessage&&) noexcept = default;

  void
  PathTransferMessage::Clear()
  {
    P.Zero();
    T.Clear();
    Zero(Y);
    version = 0;
  }

}  // namespace llarp::routing
