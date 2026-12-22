#pragma once

#include <llarp/dht/dht.h>
#include <llarp/dht/key.hpp>
#include <llarp/path/path_types.hpp>
#include <llarp/runtime/task.hpp>

#include <vector>

namespace llarp::dht
{
  constexpr size_t MAX_MSG_SIZE = 2048;

  struct IMessage
  {
    virtual ~IMessage() = default;

    /// construct
    IMessage(const Key_t& from) : From(from)
    {}

    using Ptr_t = std::unique_ptr<IMessage>;

    virtual runtime::Task<bool>
    HandleMessage(struct llarp_dht_context* dht, std::vector<Ptr_t>& replies) const = 0;

    Key_t From;
    PathID_t pathID;
    uint64_t version = llarp::constants::proto_version;
  };

  IMessage::Ptr_t
  DecodeMesssage(const Key_t& from, std::span<const byte_t> buf, bool relayed = false);

  bool
  DecodeMesssageList(
      Key_t from,
      std::span<const byte_t> buf,
      std::vector<IMessage::Ptr_t>& dst,
      bool relayed = false);
}  // namespace llarp::dht
