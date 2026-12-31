#pragma once

#include <llarp/constants/proto.hpp>
#include <llarp/path/path_types.hpp>

#include <cstdint>

namespace llarp
{
  struct ILinkSession;

  struct LinkMessageHeader
  {
    /// who did this message come from or is going to
    ILinkSession* session = nullptr;
    uint64_t version = llarp::constants::proto_version;

    PathID_t pathid;
    /// Optional local-only flow sub-key (never serialized on the wire) used by endpoints to
    /// isolate multiple conversations that share the same PathID_t inside OutboundMessageHandler.
    uint64_t flow_key = 0;
  };
}  // namespace llarp
