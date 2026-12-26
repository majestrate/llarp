#pragma once
#include <llarp/dht/taglookup.hpp>

namespace llarp::dht
{
  struct RelayedTagLookup : public TagLookup
  {
    PathID_t pathID{};

    RelayedTagLookup(
        const PathID_t& path, uint64_t txid, const service::Tag& target, AbstractContext* ctx);

    runtime::Task<void>
    SendReply() override;
  };
}  // namespace llarp::dht
