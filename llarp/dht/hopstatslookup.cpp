#include <llarp/util/alloc.h>
#include <llarp/dht/hopstatslookup.hpp>

#include <llarp/dht/context.hpp>
#include <llarp/dht/messages/findhopstats.hpp>
#include <llarp/path/path.hpp>
#include <llarp/router/abstractrouter.hpp>
#include <llarp/routing/dht_message.hpp>

namespace llarp::dht
{
  HopStatsLookup::HopStatsLookup(
      const TXOwner& whoasked,
      const RouterID& queryTarget,
      std::optional<RouterID> peer,
      AbstractContext* ctx)
      : TX<RouterID, HopStatsRecord>(whoasked, queryTarget, ctx), filter(std::move(peer))
  {}

  bool
  HopStatsLookup::Validate(const HopStatsRecord&) const
  {
    return true;
  }

  void
  HopStatsLookup::Start(const TXOwner& peer)
  {
    parent->DHTSendTo(peer.node.Router(), new FindHopStatsMessage(peer.txid, target, filter));
  }

  runtime::Task<void>
  HopStatsLookup::SendReply()
  {
    co_return;
  }

  RemoteHopStatsLookup::RemoteHopStatsLookup(
      path::Path_ptr queryPath,
      uint64_t txid,
      const RouterID& queryTarget,
      std::optional<RouterID> peer,
      AbstractContext* ctx)
      : HopStatsLookup(TXOwner{ctx->OurKey(), txid}, queryTarget, std::move(peer), ctx)
      , path(std::move(queryPath))
  {}

  void
  RemoteHopStatsLookup::Start(const TXOwner& peer)
  {
    auto* parentCtx = parent;
    auto* router = parent->GetRouter();
    auto& logicActor = router->logicActor();
    auto queryPath = path;
    const auto queryTarget = target;
    const auto queryFilter = filter;
    logicActor.dispatch(
        [parentCtx,
         router,
         &logicActor,
         queryPath = std::move(queryPath),
         peer,
         queryTarget,
         queryFilter]() -> runtime::Task<void> {
          if (not queryPath)
          {
            parentCtx->pendingHopStatsLookups().NotFound(peer, nullptr);
            co_return;
          }

          routing::DHTMessage msg;
          msg.M.emplace_back(new FindHopStatsMessage(peer.txid, queryTarget, queryFilter));
          auto& pathActor = queryPath->owningActor();
          if (not co_await pathActor.schedule())
          {
            if (co_await logicActor.schedule())
              parentCtx->pendingHopStatsLookups().NotFound(peer, nullptr);
            co_return;
          }
          msg.S = queryPath->NextSeqNo();
          if (not co_await queryPath->SendRoutingMessage(msg, router))
          {
            if (not co_await logicActor.schedule())
              co_return;
            parentCtx->pendingHopStatsLookups().NotFound(peer, nullptr);
          }
        });
  }
}  // namespace llarp::dht
