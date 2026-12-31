#pragma once

#include <llarp/router_contact.hpp>
#include <llarp/router_id.hpp>
#include <llarp/runtime/waiter.hpp>

#include <coroutine>
#include <memory>
#include <vector>

namespace llarp
{
  class NodeDB;
}  // namespace llarp

namespace llarp::runtime
{
  class Actor;
}  // namespace llarp::runtime

namespace llarp::service
{
  using RouterLookupResolver = runtime::Resolver<std::vector<RouterContact>>;

  struct RouterLookupJob
  {
    RouterLookupJob(
        uint64_t txid,
        llarp_time_t started,
        RouterID router,
        std::shared_ptr<NodeDB> nodedb,
        runtime::Actor* logicActor,
        RouterLookupResolver* resolver);

    RouterID router;
    std::shared_ptr<NodeDB> nodedb;
    runtime::Actor* logicActor;
    RouterLookupResolver* resolver;
    uint64_t txid;
    llarp_time_t started;

    bool
    IsExpired(llarp_time_t now) const;

    void
    InformResult(std::vector<RouterContact> result);
  };
}  // namespace llarp::service
