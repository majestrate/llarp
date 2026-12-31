#include <llarp/util/alloc.h>
#include <llarp/dht/messages/findrouter.hpp>

#include <llarp/dht/context.hpp>
#include <llarp/dht/messages/gotrouter.hpp>
#include <llarp/nodedb.hpp>
#include <llarp/path/path_context.hpp>
#include <llarp/router/abstractrouter.hpp>
#include <llarp/routing/dht_message.hpp>

#include <algorithm>

namespace llarp::dht
{
  static auto logcat = log::Cat("dht");

  runtime::Task<bool>
  RelayedFindRouterMessage::HandleMessage(
      llarp_dht_context* ctx, std::vector<std::unique_ptr<IMessage>>& replies) const
  {
    auto& dht = *ctx->impl;
    /// lookup for us, send an immeidate reply
    const Key_t us = dht.OurKey();
    const Key_t k{targetKey};
    if (exploritory or not targetKey.IsValidIdentity())
    {
      log::error(logcat, "invalid relayed FRM: exploratory or invalid identity");
      co_return false;
    }
    if (k == us)
    {
      auto path = dht.GetRouter()->pathContext().GetByUpstream(targetKey, pathID);
      if (path)
      {
        replies.emplace_back(new GotRouterMessage(k, txid, {dht.GetRouter()->rc()}, false));
        co_return true;
      }
      co_return false;
    }

    Key_t peer;
    // check if we know this in our nodedb first
    if (not dht.GetRouter()->SessionToRouterAllowed(targetKey))
    {
      // explicitly disallowed by network
      replies.emplace_back(new GotRouterMessage(k, txid, {}, false));
      co_return true;
    }
    // check netdb
    const auto now = dht.Now();
    const auto rc = co_await dht.GetRouter()->nodedb()->FindClosestTo(k);
    auto& logicActor = dht.GetRouter()->logicActor();
    co_return co_await logicActor.invoke([&, this] {
      if (rc.pubkey == targetKey and not rc.IsExpired(now) and not rc.ExpiresSoon(now))
      {
        replies.emplace_back(new GotRouterMessage(k, txid, {rc}, false));
        return true;
      }
      peer = Key_t(rc.pubkey);
      // lookup if we don't have it in our nodedb or it is expiring/expired
      dht.LookupRouterForPath(targetKey, txid, pathID, peer);
      return true;
    });
  }

  FindRouterMessage::~FindRouterMessage() = default;

  runtime::Task<bool>
  FindRouterMessage::HandleMessage(
      llarp_dht_context* ctx, std::vector<std::unique_ptr<IMessage>>& replies) const
  {
    auto& dht = *ctx->impl;

    if (!dht.AllowTransit())
    {
      log::warning(logcat, "Got DHT lookup from {} when we are not allowing dht transit", From);
      co_return false;
    }
    if (dht.pendingRouterLookups().HasPendingLookupFrom({From, txid}))
    {
      log::warning(logcat, "Duplicate FRM from {} txid={}", From.ToHex(), txid);
      co_return false;
    }
    RouterContact found;
    const Key_t k(targetKey);
    if (exploritory)
      co_return co_await dht.HandleExploritoryRouterLookup(From, txid, targetKey, replies);
    if (not targetKey.IsValidIdentity())
    {
      log::error(logcat, "invalid FRM from {} key is not a valid identity", From.ToHex());
      co_return false;
    }
    co_await dht.LookupRouterRelayed(From, txid, k, !iterative, replies);
    co_return true;
  }

  FindRouterMessage::FindRouterMessage(const Key_t& from) : IMessage(from)
  {}

  FindRouterMessage::FindRouterMessage(uint64_t id, const RouterID& target)
      : IMessage({}), targetKey(target), txid(id)
  {}

  FindRouterMessage::FindRouterMessage(uint64_t id) : IMessage({}), exploritory(true), txid(id)
  {
    Randomize(targetKey);
  }

  RelayedFindRouterMessage::RelayedFindRouterMessage(const Key_t& from) : FindRouterMessage(from)
  {}
}  // namespace llarp::dht
