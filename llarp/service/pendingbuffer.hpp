#pragma once

#include <llarp/service/protocol.hpp>
#include <llarp/util/buffer.hpp>
#include <vector>

namespace llarp::service
{
  struct PendingBuffer
  {
    std::vector<byte_t> payload;
    ProtocolType protocol;

    std::span<byte_t>
    Buffer();

    PendingBuffer(std::span<const byte_t> buf, ProtocolType t);
    PendingBuffer(std::vector<byte_t>&& buf, ProtocolType t) noexcept;
    PendingBuffer(const PendingBuffer&);
    PendingBuffer(PendingBuffer&&) noexcept;
    PendingBuffer&
    operator=(const PendingBuffer&);
    PendingBuffer&
    operator=(PendingBuffer&&) noexcept;
    ~PendingBuffer();
  };

}  // namespace llarp::service
