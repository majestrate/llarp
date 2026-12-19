#include <llarp/util/alloc.h>
#include "router_lookup_job.hpp"

#include <llarp/nodedb.hpp>
#include <llarp/util/logging.hpp>
#include <utility>

namespace llarp::service
{
  RouterLookupJob::RouterLookupJob(
      uint64_t id,
      llarp_time_t start,
      RouterID r,
      std::shared_ptr<NodeDB> db,
      RouterLookupWaiter* w)
      : router(std::move(r)), nodedb(std::move(db)), waiter(w), txid(id), started(start)
  {}

  void
  RouterLookupJob::InformResult(std::vector<RouterContact> result)
  {
    if (result.empty() and nodedb)
    {
      LogInfo("could not find ", router, ", remove it from nodedb");
      nodedb->Remove(router);
    }
    if (waiter)
    {
      waiter->results = std::move(result);
      waiter->handle.resume();
    }
  }

}  // namespace llarp::service
