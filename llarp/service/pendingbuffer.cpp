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

  PendingBuffer::PendingBuffer(std::vector<byte_t>&& buf, ProtocolType t) noexcept
      : payload{std::move(buf)}, protocol{t}
  {}

  PendingBuffer::PendingBuffer(const PendingBuffer&) = default;
  PendingBuffer::PendingBuffer(PendingBuffer&&) noexcept = default;
  PendingBuffer&
  PendingBuffer::operator=(const PendingBuffer&) = default;
  PendingBuffer&
  PendingBuffer::operator=(PendingBuffer&&) noexcept = default;
  PendingBuffer::~PendingBuffer() = default;
}  // namespace llarp::service
