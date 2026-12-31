#pragma once

#include <llarp/constants/proto.hpp>
#include <llarp/dht/dht.h>
#include <llarp/dht/key.hpp>
#include <llarp/path/path_types.hpp>

namespace llarp::dht
{
  constexpr size_t MAX_MSG_SIZE = 2048;

  struct MessageHeader
  {
    Key_t From;
    PathID_t pathID;
    uint64_t version = llarp::constants::proto_version;

    MessageHeader() = default;
    explicit MessageHeader(const Key_t& from);
  };
}  // namespace llarp::dht
