#pragma once

#include <llarp/constants/proto.hpp>
#include <cstdint>

namespace llarp::exit
{
  struct Policy
  {
    uint64_t proto = 0;
    uint64_t port = 0;
    uint64_t drop = 0;
    uint64_t version = llarp::constants::proto_version;
  };
}  // namespace llarp::exit
