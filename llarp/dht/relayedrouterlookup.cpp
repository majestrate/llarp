#include <llarp/util/alloc.h>
#include <llarp/dht/relayedrouterlookup.hpp>

#include <llarp/dht/context.hpp>
#include <llarp/dht/messages/gotrouter.hpp>

#include <llarp/path/path_context.hpp>
#include <llarp/router/abstractrouter.hpp>
#include <llarp/routing/dht_message.hpp>
#include <llarp/util/logging.hpp>

namespace llarp::dht
{
  namespace
  {
    auto logcat = log::Cat("dht");
  }

  RelayedRouterLookup::RelayedRouterLookup(
      const PathID_t& path, uint64_t txid, const RouterID& _target, AbstractContext* ctx)
      : RecursiveRouterLookup(TXOwner{ctx->OurKey(), txid}, _target, ctx), pathID(path)
  {}

  runtime::Task<void>
  RelayedRouterLookup::SendReply()
  {
    auto path = parent->GetRouter()->pathContext().GetByUpstream(parent->OurKey().Router(), pathID);
    if (!path)
    {
      log::warning(
          logcat,
          "did not send reply for relayed dht request, no such path "
          "for pathid={}",
          pathID.ToHex());
      co_return;
    }
    if (valuesFound.size())
    {
      RouterContact found;
      for (const auto& rc : valuesFound)
      {
        if (rc.OtherIsNewer(found))
          found = rc;
      }
      valuesFound.clear();
      if (not found.pubkey.IsZero())
      {
        valuesFound.resize(1);
        valuesFound[0] = found;
      }
      else
      {
        log::warning(logcat, "We found a null RC for dht request, dropping it");
      }
    }
    routing::DHTMessage msg;
    msg.M.emplace_back(new GotRouterMessage(parent->OurKey(), whoasked.txid, valuesFound, true));
    if (not co_await path->SendRoutingMessage(msg, parent->GetRouter()))
    {
      log::warning(
          logcat,
          "failed to send routing message when informing result of dht "
          "request, pathid={}",
          pathID.ToHex());
    }
  }
}  // namespace llarp::dht
