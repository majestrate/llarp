#include <llarp/util/alloc.h>
#include <llarp/service/router_lookup_job.hpp>

#include <llarp/nodedb.hpp>
#include <llarp/runtime/actor.hpp>
#include <llarp/util/logging.hpp>
#include <utility>

namespace llarp::service
{
  static auto logcat = log::Cat("service");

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
      auto& dbActor = nodedb->actor();
      dbActor.dispatch([db = nodedb, r = router] {
        log::info(logcat, "could not find {}, remove it from nodedb", r);
        return db->Remove(r);
      });
    }
    if (auto* w = std::exchange(waiter, nullptr))
    {
      w->results = std::move(result);
      if (auto h = std::exchange(w->handle, {}))
        h.resume();
    }
  }

  bool
  RouterLookupJob::IsExpired(llarp_time_t now) const
  {
    if (now < started)
      return false;
    return now - started > 30s;
  }

}  // namespace llarp::service
