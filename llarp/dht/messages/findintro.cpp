#include <llarp/util/alloc.h>
#include <llarp/dht/context.hpp>
#include <llarp/dht/messages/findintro.hpp>
#include <llarp/dht/messages/gotintro.hpp>
#include <llarp/routing/message.hpp>
#include <llarp/router/abstractrouter.hpp>
#include <llarp/nodedb.hpp>

namespace llarp::dht
{
  static auto logcat = log::Cat("dht");

  FindIntroMessage::~FindIntroMessage() = default;

  runtime::Task<bool>
  FindIntroMessage::HandleMessage(
      llarp_dht_context* ctx, std::vector<IMessage::Ptr_t>& replies) const
  {
    auto& dht = *ctx->impl;
    if (dht.pendingIntrosetLookups().HasPendingLookupFrom(TXOwner{From, txID}))
    {
      log::warning(logcat, "duplicate FIM from {} txid={}", From, txID);
      co_return false;
    }

    if (not tagName.Empty())
    {
      co_return false;
    }
    // bad request (request for zero-key)
    if (location.IsZero())
    {
      // we dont got it
      replies.emplace_back(new GotIntroMessage({}, txID));
      co_return true;
    }

    // we are relaying this message for e.g. a client
    if (relayed)
    {
      if (relayOrder >= IntroSetStorageRedundancy)
      {
        log::warning(logcat, "Invalid relayOrder received: {}", relayOrder);
        replies.emplace_back(new GotIntroMessage({}, txID));
        co_return true;
      }

      auto closestRCs = co_await dht.GetRouter()->nodedb()->FindManyClosestTo(
          location, IntroSetStorageRedundancy);
      auto& logicActor = dht.GetRouter()->logicActor();
      co_return co_await logicActor.invoke([this, &closestRCs, &replies, &dht] {
        if (closestRCs.size() <= relayOrder)
        {
          log::warning(logcat, "Can't fulfill FindIntro for relayOrder: {}", relayOrder);
          replies.emplace_back(new GotIntroMessage({}, txID));
          return true;
        }

        const auto& entry = closestRCs[relayOrder];
        Key_t peer = Key_t(entry.pubkey);
        dht.LookupIntroSetForPath(location, txID, pathID, peer, 0);
        return true;
      });
    }
    else
    {
      // we should have this value if introset was propagated properly
      const auto maybe = dht.GetIntroSetByLocation(location);
      if (maybe)
      {
        replies.emplace_back(new GotIntroMessage({*maybe}, txID));
      }
      else
      {
        log::warning(logcat, "Got FIM with relayed == false and we don't have entry");
        replies.emplace_back(new GotIntroMessage({}, txID));
      }
    }
    co_return true;
  }

  FindIntroMessage::FindIntroMessage(const Key_t& from, bool relay, uint64_t order) : IMessage(from)
  {
    relayed = relay;
    relayOrder = order;
  }

  FindIntroMessage::FindIntroMessage(const llarp::service::Tag& tag, uint64_t txid)
      : IMessage({}), tagName(tag), txID(txid)
  {}

  FindIntroMessage::FindIntroMessage(uint64_t txid, const Key_t& addr, uint64_t order)
      : IMessage({}), location(addr), txID(txid), relayOrder(order)
  {
    tagName.Zero();
  }
}  // namespace llarp::dht
