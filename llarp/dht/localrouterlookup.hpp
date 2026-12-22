#pragma once
#include <llarp/dht/recursiverouterlookup.hpp>

#include <llarp/path/path_types.hpp>
#include <llarp/router_contact.hpp>
#include <llarp/router_id.hpp>

namespace llarp::dht
{
  struct LocalRouterLookup : public RecursiveRouterLookup
  {
    PathID_t localPath{};

    LocalRouterLookup(
        const PathID_t& path, uint64_t txid, const RouterID& target, AbstractContext* ctx);

    runtime::Task<void>
    SendReply() override;
  };
}  // namespace llarp::dht
