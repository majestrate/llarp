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

    inline std::span<byte_t>
    Buffer()
    {
      return std::span<byte_t>{payload};
    }

    PendingBuffer(std::span<const byte_t> buf, ProtocolType t)
        : payload{buf.begin(), buf.end()}, protocol{t}
    {}
  };

}  // namespace llarp::service
