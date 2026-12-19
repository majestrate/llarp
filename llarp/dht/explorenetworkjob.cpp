#include <llarp/util/alloc.h>
#include "explorenetworkjob.hpp"

#include "context.hpp"
#include <llarp/dht/messages/findrouter.hpp>
#include <llarp/router/abstractrouter.hpp>

#include <llarp/nodedb.hpp>

#include <llarp/tooling/dht_event.hpp>

namespace llarp::dht
{
  void
  ExploreNetworkJob::Start(const TXOwner& peer)
  {
    auto msg = new FindRouterMessage(peer.txid);
    parent->DHTSendTo(peer.node.Router(), msg);
  }

  runtime::Task<void>
  ExploreNetworkJob::SendReply()
  {
    llarp::LogDebug("got ", valuesFound.size(), " routers from exploration");

    auto* router = parent->GetRouter();
    for (const auto& pk : valuesFound)
    {
      // lookup router
      if (router and router->nodedb()->Has(pk))
        continue;
      [](AbstractRouter* r,
         runtime::Task<std::optional<std::vector<RouterContact>>> task,
         RouterID id) -> runtime::FireAndForget {
        if (auto res = co_await std::move(task))
        {
          if (r)
          {
            co_await r->logicActor().schedule();
            r->HandleDHTLookupForExplore(id, *res);
          }
        }
      }(router, parent->LookupRouter(pk), pk);
    }
    co_return;
  }
}  // namespace llarp::dht
