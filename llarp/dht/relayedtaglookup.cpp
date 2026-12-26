#include <llarp/util/alloc.h>
#include <llarp/dht/relayedtaglookup.hpp>

#include <llarp/dht/context.hpp>
#include <llarp/dht/messages/gotintro.hpp>
#include <llarp/path/path_context.hpp>
#include <llarp/router/abstractrouter.hpp>
#include <llarp/routing/dht_message.hpp>

namespace llarp::dht
{
  static auto logcat = log::Cat("dht");

  RelayedTagLookup::RelayedTagLookup(
      const PathID_t& path, uint64_t txid, const service::Tag& _target, AbstractContext* ctx)
      : TagLookup(TXOwner{ctx->OurKey(), txid}, _target, ctx, 0), pathID(path)
  {}

  runtime::Task<void>
  RelayedTagLookup::SendReply()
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
    routing::DHTMessage msg;
    msg.M.emplace_back(new GotIntroMessage(valuesFound, whoasked.txid));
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
