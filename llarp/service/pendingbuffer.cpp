#include <llarp/service/pendingbuffer.hpp>

namespace llarp::service
{
  std::span<byte_t>
  PendingBuffer::Buffer()
  {
    return std::span<byte_t>{payload};
  }

  PendingBuffer::PendingBuffer(std::span<const byte_t> buf, ProtocolType t)
      : payload{buf.begin(), buf.end()}, protocol{t}
  {}
}  // namespace llarp::service
