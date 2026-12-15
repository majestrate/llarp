#pragma once

#include <llarp/util/buffer.hpp>
#include <vector>

namespace llarp::dns
{
  /// base type for serializable dns entities
  struct Serialize
  {
    virtual ~Serialize() = 0;

    /// encode entity to buffer
    virtual bool
    Encode(std::span<byte_t>& buf) const = 0;

    /// decode entity from buffer
    virtual bool
    Decode(std::span<byte_t>& buf) = 0;
  };

  bool
  EncodeRData(std::span<byte_t>& buf, const std::vector<byte_t>& rdata);

  bool
  DecodeRData(std::span<byte_t>& buf, std::vector<byte_t>& rdata);

}  // namespace llarp::dns
