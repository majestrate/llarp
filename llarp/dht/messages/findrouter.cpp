#include <llarp/util/alloc.h>
#include <llarp/dht/message.hpp>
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
  HandleMessage(const FindRouterMessage& msg, llarp_dht_context* ctx, std::vector<Message>& replies)
  {
    auto& dht = *ctx->impl;
    const Key_t k{msg.targetKey};

    if (msg.relayed)
    {
      const Key_t us = dht.OurKey();
      if (msg.exploritory or not msg.targetKey.IsValidIdentity())
      {
        log::error(logcat, "invalid relayed FRM: exploratory or invalid identity");
        co_return false;
      }
      if (k == us)
      {
        auto path = dht.GetRouter()->pathContext().GetByUpstream(msg.targetKey, msg.pathID);
        if (path)
        {
          replies.emplace_back(GotRouterMessage(k, msg.txid, {dht.GetRouter()->rc()}, false));
          co_return true;
        }
        co_return false;
      }

      if (not dht.GetRouter()->SessionToRouterAllowed(msg.targetKey))
      {
        replies.emplace_back(GotRouterMessage(k, msg.txid, {}, false));
        co_return true;
      }
      const auto now = dht.Now();
      const auto rc = co_await dht.GetRouter()->nodedb()->FindClosestTo(k);
      auto& logicActor = dht.GetRouter()->logicActor();
      co_return co_await logicActor.invoke([&] {
        if (rc.pubkey == msg.targetKey and not rc.IsExpired(now) and not rc.ExpiresSoon(now))
        {
          replies.emplace_back(GotRouterMessage(k, msg.txid, {rc}, false));
          return true;
        }
        const Key_t peer{rc.pubkey};
        dht.LookupRouterForPath(msg.targetKey, msg.txid, msg.pathID, peer);
        return true;
      });
    }

    if (!dht.AllowTransit())
    {
      log::warning(logcat, "Got DHT lookup from {} when we are not allowing dht transit", msg.From);
      co_return false;
    }
    if (dht.pendingRouterLookups().HasPendingLookupFrom({msg.From, msg.txid}))
    {
      log::warning(logcat, "Duplicate FRM from {} txid={}", msg.From.ToHex(), msg.txid);
      co_return false;
    }
    if (msg.exploritory)
      co_return co_await dht.HandleExploritoryRouterLookup(
          msg.From, msg.txid, msg.targetKey, replies);
    if (not msg.targetKey.IsValidIdentity())
    {
      log::error(logcat, "invalid FRM from {} key is not a valid identity", msg.From.ToHex());
      co_return false;
    }
    co_await dht.LookupRouterRelayed(msg.From, msg.txid, k, !msg.iterative, replies);
    co_return true;
  }

  FindRouterMessage::FindRouterMessage(const Key_t& from, bool relayed_)
      : MessageHeader(from), relayed(relayed_)
  {}

  FindRouterMessage::FindRouterMessage(uint64_t id, const RouterID& target)
      : MessageHeader{}, targetKey(target), txid(id)
  {}

  FindRouterMessage::FindRouterMessage(uint64_t id) : MessageHeader{}, exploritory(true), txid(id)
  {
    Randomize(targetKey);
  }
}  // namespace llarp::dht
