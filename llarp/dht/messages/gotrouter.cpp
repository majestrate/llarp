#include <llarp/util/alloc.h>
#include <llarp/dht/context.hpp>
#include <llarp/dht/messages/gotrouter.hpp>

#include <memory>
#include <llarp/path/path_context.hpp>
#include <llarp/router/abstractrouter.hpp>
#include <llarp/router/i_rc_lookup_handler.hpp>
#include <llarp/tooling/rc_event.hpp>

namespace llarp::dht
{
  static auto logcat = log::Cat("dht");

  GotRouterMessage::~GotRouterMessage() = default;

  runtime::Task<bool>
  GotRouterMessage::HandleMessage(
      llarp_dht_context* ctx,
      [[maybe_unused]] std::vector<std::unique_ptr<IMessage>>& replies) const
  {
    auto& dht = *ctx->impl;
    if (relayed)
    {
      auto pathset = ctx->impl->GetRouter()->pathContext().GetLocalPathSet(pathID);
      auto copy = std::make_shared<const GotRouterMessage>(*this);
      co_return pathset && pathset->HandleGotRouterMessage(copy);
    }
    // not relayed
    const TXOwner owner(From, txid);

    if (dht.pendingExploreLookups().HasPendingLookupFrom(owner))
    {
      log::debug(logcat, "got {} results in GRM for explore", nearKeys.size());
      if (nearKeys.empty())
        dht.pendingExploreLookups().NotFound(owner, closerTarget);
      else
      {
        dht.pendingExploreLookups().Found(owner, From.Router(), nearKeys);
      }
      co_return true;
    }
    // not explore lookup
    if (dht.pendingRouterLookups().HasPendingLookupFrom(owner))
    {
      log::debug(logcat, "got {} results in GRM for lookup", foundRCs.size());
      if (foundRCs.empty())
        dht.pendingRouterLookups().NotFound(owner, closerTarget);
      else if (foundRCs[0].pubkey.IsZero())
        co_return false;
      else
        dht.pendingRouterLookups().Found(owner, foundRCs[0].pubkey, foundRCs);
      co_return true;
    }
    // store if valid
    for (const auto& rc : foundRCs)
    {
      if (not co_await dht.GetRouter()->rcLookupHandler().CheckRC(rc))
        co_return false;
      if (txid == 0)  // txid == 0 on gossip
      {
        auto* router = dht.GetRouter();
        router->GossipRCIfNeeded(rc);
      }
    }
    co_return true;
  }
}  // namespace llarp::dht
