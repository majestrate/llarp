#pragma once

#include <llarp/constants/proto.hpp>
#include <llarp/path/path_types.hpp>
#include <llarp/runtime/task.hpp>
#include <llarp/util/buffer.hpp>

#include <type_traits>

namespace llarp
{
  struct AbstractRouter;
}  // namespace llarp

namespace llarp::routing::detail
{
  constexpr size_t
  bencode_uint_digits(uint64_t v) noexcept
  {
    size_t digits = 1;
    while (v >= 10)
    {
      v /= 10;
      ++digits;
    }
    return digits;
  }

  constexpr size_t
  bencode_int_size(uint64_t v) noexcept
  {
    // "i<digits>e"
    return 2 + bencode_uint_digits(v);
  }

  constexpr size_t
  bencode_span_size(size_t len) noexcept
  {
    // "<digits>:<len bytes>"
    return bencode_uint_digits(len) + 1 + len;
  }
}  // namespace llarp::routing::detail

namespace llarp::routing
{
  struct IMessageHandler;

  struct MessageHeader
  {
    uint64_t S{0};
    uint64_t version = llarp::constants::proto_version;
    PathID_t from;
    /// Local-only inbound TunnelNonce ECN/flags byte (Y[31]) from relay v1 messages.
    /// Not serialized on the wire; 0 for legacy v0 relay messages.
    byte_t tunnel_flags{0};

    bool
    operator<(const MessageHeader& other) const noexcept;

    size_t
    header_overhead() const noexcept;
  };
}  // namespace llarp::routing

namespace llarp
{
  template <typename T>
    requires std::is_base_of_v<routing::MessageHeader, T>
  size_t
  total_size_for(const T& t)
  {
    return t.total_size();
  }
}  // namespace llarp
