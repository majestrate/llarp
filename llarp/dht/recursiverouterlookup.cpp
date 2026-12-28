#include <llarp/util/alloc.h>
#include <llarp/dht/recursiverouterlookup.hpp>

#include <llarp/dht/context.hpp>
#include <llarp/dht/messages/findrouter.hpp>
#include <llarp/dht/messages/gotrouter.hpp>

#include <llarp/router/abstractrouter.hpp>
#include <llarp/router/i_rc_lookup_handler.hpp>

#include <utility>

namespace llarp::dht
{
  static auto logcat = log::Cat("dht");

  RecursiveRouterLookup::RecursiveRouterLookup(
      const TXOwner& _whoasked, const RouterID& _target, AbstractContext* ctx)
      : TX<RouterID, RouterContact>(_whoasked, _target, ctx)
  {
    peersAsked.insert(ctx->OurKey());
  }

  bool
  RecursiveRouterLookup::Validate(const RouterContact& rc) const
  {
    if (rc.pubkey != target)
    {
      log::warning(logcat, "rc from lookup result does not match target");
      return false;
    }
    if (!rc.Verify(parent->Now()))
    {
      log::warning(logcat, "rc from lookup result is invalid");
      return false;
    }
    return true;
  }

  void
  RecursiveRouterLookup::Start(const TXOwner& peer)
  {
    parent->DHTSendTo(peer.node.Router(), new FindRouterMessage(peer.txid, target));
  }

  runtime::Task<void>
  RecursiveRouterLookup::SendReply()
  {
    if (valuesFound.size())
    {
      RouterContact found;
      for (const auto& rc : valuesFound)
      {
        if (found.OtherIsNewer(rc) && co_await parent->GetRouter()->rcLookupHandler().CheckRC(rc))
          found = rc;
      }
      valuesFound.clear();
      if (not found.pubkey.IsZero())
        valuesFound.emplace_back(found);
    }
    if (whoasked.node != parent->OurKey())
    {
      parent->DHTSendTo(
          whoasked.node.Router(),
          new GotRouterMessage({}, whoasked.txid, valuesFound, false),
          false);
    }
    co_return;
  }
}  // namespace llarp::dht
