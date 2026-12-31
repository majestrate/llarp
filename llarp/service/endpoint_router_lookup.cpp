#include <llarp/service/endpoint_router_lookup.hpp>

#include <llarp/service/endpoint_util.hpp>

#include <utility>

namespace llarp::service
{
  void
  RouterLookupState::Expire(llarp_time_t now)
  {
    EndpointUtil::ExpirePendingRouterLookups(now, pendingRouters);
  }

  void
  RouterLookupState::CancelAll()
  {
    auto pending = std::exchange(pendingRouters, {});
    for (auto& [id, job] : pending)
    {
      job.nodedb.reset();
      job.InformResult({});
    }
  }

  bool
  RouterLookupState::ShouldCheckKnown(const RouterID& router)
  {
    return knownRoutersFilter.Insert(router);
  }

  bool
  RouterLookupState::HasPending(const RouterID& router) const
  {
    return pendingRouters.find(router) != pendingRouters.end();
  }

  void
  RouterLookupState::ResolveVerified(
      const RouterID& id, const std::vector<RouterContact>& foundRCs, bool valid)
  {
    auto itr = pendingRouters.find(id);
    if (itr == pendingRouters.end())
      return;
    auto job = std::move(itr->second);
    pendingRouters.erase(itr);
    if (valid)
      job.InformResult(foundRCs);
    else
      job.InformResult({});
  }

  void
  RouterLookupState::ResolveEmptyByTxID(uint64_t txid)
  {
    std::vector<RouterLookupJob> matched;
    for (auto itr = pendingRouters.begin(); itr != pendingRouters.end();)
    {
      if (itr->second.txid == txid)
      {
        matched.push_back(std::move(itr->second));
        itr = pendingRouters.erase(itr);
      }
      else
        ++itr;
    }
    for (auto& job : matched)
      job.InformResult({});
  }

}  // namespace llarp::service
