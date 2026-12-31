#pragma once
#include <llarp/dht/recursiverouterlookup.hpp>

#include <llarp/path/path_types.hpp>
#include <llarp/router_contact.hpp>

namespace llarp
{
  struct RouterID;
}  // namespace llarp

namespace llarp::dht
{
  struct RelayedRouterLookup : public RecursiveRouterLookup
  {
    PathID_t pathID{};

    RelayedRouterLookup(
        const PathID_t& path, uint64_t txid, const RouterID& target, AbstractContext* ctx);

    runtime::Task<void>
    SendReply() override;
  };
}  // namespace llarp::dht
