#pragma once

#include <string>

namespace llarp
{
  namespace dns
  {
    using name_t = std::string;

    /// decode name from buffer
    bool
    decode_name(std::span<byte_t>& buf, name_t& name);

    /// encode name to buffer
    bool
    encode_name(std::span<byte_t>& buf, const name_t& name);

  }  // namespace dns
}  // namespace llarp
