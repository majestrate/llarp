#pragma once

#include <llarp/util/bencode.hpp>

namespace llarp
{
  namespace exit
  {
    struct Policy
    {
      uint64_t proto = 0;
      uint64_t port = 0;
      uint64_t drop = 0;
      uint64_t version = llarp::constants::proto_version;

      bool
      BDecode(std::span<const byte_t>& buf)
      {
        return bencode_decode_dict(*this, buf);
      }

      bool
      DecodeKey(std::span<const byte_t> k, std::span<const byte_t>& val);

      bool
      BEncode(std::span<byte_t>& buf) const;
    };
  }  // namespace exit
}  // namespace llarp
