#include <llarp/util/alloc.h>
#include "router_lookup_job.hpp"

#include <llarp/nodedb.hpp>
#include <llarp/runtime/actor.hpp>
#include <llarp/util/logging.hpp>
#include <utility>

namespace llarp::service
{
  RouterLookupJob::RouterLookupJob(
      uint64_t id,
      llarp_time_t start,
      RouterID r,
      std::shared_ptr<NodeDB> db,
      runtime::Actor* logic,
      RouterLookupWaiter* w)
      : router(std::move(r))
      , nodedb(std::move(db))
      , logicActor(logic)
      , waiter(w)
      , txid(id)
      , started(start)
  {}

  void
  RouterLookupJob::InformResult(std::vector<RouterContact> result)
  {
    if (result.empty() and nodedb)
    {
      nodedb->actor().dispatch([db = nodedb, r = router] {
        LogInfo("could not find ", r, ", remove it from nodedb");
        return db->Remove(r);
      });
    }
    if (waiter)
    {
      waiter->results = std::move(result);
      waiter->handle.resume();
    }
  }

}  // namespace llarp::service
