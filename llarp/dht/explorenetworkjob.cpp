#include <llarp/util/alloc.h>
#include <llarp/dht/explorenetworkjob.hpp>

#include <llarp/dht/context.hpp>
#include <llarp/dht/messages/findrouter.hpp>
#include <llarp/dht/messages/gotrouter.hpp>
#include <llarp/router/abstractrouter.hpp>

#include <llarp/nodedb.hpp>

namespace llarp::dht
{
  static auto logcat = log::Cat("dht");

  void
  ExploreNetworkJob::Start(const TXOwner& peer)
  {
    auto msg = new FindRouterMessage(peer.txid);
    parent->DHTSendTo(peer.node.Router(), msg);
  }

  runtime::Task<void>
  ExploreNetworkJob::SendReply()
  {
    log::debug(logcat, "got {} routers from exploration", valuesFound.size());

    auto* router = parent->GetRouter();
    if (not router)
      co_return;
    size_t lookups = 0;
    for (const auto& pk : valuesFound)
    {
      // lookup router
      if (not pk.IsValidIdentity())
        continue;
      if (lookups >= GotRouterMessage::MaxNearKeys)
        break;
      if (co_await router->nodedb()->Has(pk))
        continue;
      if (not co_await router->logicActor().schedule())
        co_return;
      auto task = parent->LookupRouter(pk);
      ++lookups;
      router->logicActor().dispatch(
          [r = router, task = std::move(task), id = pk]() mutable -> runtime::Task<void> {
            if (auto res = co_await std::move(task))
            {
              co_await r->logicActor().schedule();
              r->HandleDHTLookupForExplore(id, *res);
            }
          });
    }
    co_return;
  }

  ExploreNetworkJob::ExploreNetworkJob(const RouterID& peer, AbstractContext* ctx)
      : TX<RouterID, RouterID>(TXOwner{}, peer, ctx)
  {}

  bool
  ExploreNetworkJob::Validate(const RouterID& id) const
  {
    return id.IsValidIdentity();
  }
}  // namespace llarp::dht
