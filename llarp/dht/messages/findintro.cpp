#include <llarp/util/alloc.h>
#include <llarp/dht/context.hpp>
#include <llarp/dht/message.hpp>
#include <llarp/dht/messages/findintro.hpp>
#include <llarp/dht/messages/gotintro.hpp>
#include <llarp/nodedb.hpp>
#include <llarp/router/abstractrouter.hpp>

namespace llarp::dht
{
  static auto logcat = log::Cat("dht");

  runtime::Task<bool>
  HandleMessage(const FindIntroMessage& msg, llarp_dht_context* ctx, std::vector<Message>& replies)
  {
    auto& dht = *ctx->impl;
    if (dht.pendingIntrosetLookups().HasPendingLookupFrom(TXOwner{msg.From, msg.txID}))
    {
      log::warning(logcat, "duplicate FIM from {} txid={}", msg.From, msg.txID);
      co_return false;
    }

    if (not msg.tagName.Empty())
    {
      co_return false;
    }
    // bad request (request for zero-key)
    if (msg.location.IsZero())
    {
      // we dont got it
      replies.emplace_back(GotIntroMessage({}, msg.txID));
      co_return true;
    }

    // we are relaying this message for e.g. a client
    if (msg.relayed)
    {
      if (msg.relayOrder >= IntroSetStorageRedundancy)
      {
        log::warning(logcat, "Invalid relayOrder received: {}", msg.relayOrder);
        replies.emplace_back(GotIntroMessage({}, msg.txID));
        co_return true;
      }

      auto closestRCs = co_await dht.GetRouter()->nodedb()->FindManyClosestTo(
          msg.location, IntroSetStorageRedundancy);
      auto& logicActor = dht.GetRouter()->logicActor();
      co_return co_await logicActor.invoke([&msg, &closestRCs, &replies, &dht] {
        if (closestRCs.size() <= msg.relayOrder)
        {
          log::warning(logcat, "Can't fulfill FindIntro for relayOrder: {}", msg.relayOrder);
          replies.emplace_back(GotIntroMessage({}, msg.txID));
          return true;
        }

        const auto& entry = closestRCs[msg.relayOrder];
        Key_t peer = Key_t(entry.pubkey);
        dht.LookupIntroSetForPath(msg.location, msg.txID, msg.pathID, peer, 0);
        return true;
      });
    }
    else
    {
      // we should have this value if introset was propagated properly
      const auto maybe = dht.GetIntroSetByLocation(msg.location);
      if (maybe)
      {
        replies.emplace_back(GotIntroMessage({*maybe}, msg.txID));
      }
      else
      {
        log::warning(logcat, "Got FIM with relayed == false and we don't have entry");
        replies.emplace_back(GotIntroMessage({}, msg.txID));
      }
    }
    co_return true;
  }

  FindIntroMessage::FindIntroMessage(const Key_t& from, bool relay, uint64_t order)
      : MessageHeader(from), relayed(relay), relayOrder(order)
  {}

  FindIntroMessage::FindIntroMessage(const llarp::service::Tag& tag, uint64_t txid)
      : MessageHeader{}, tagName(tag), txID(txid)
  {}

  FindIntroMessage::FindIntroMessage(uint64_t txid, const Key_t& addr, uint64_t order)
      : MessageHeader{}, location(addr), txID(txid), relayOrder(order)
  {
    tagName.Zero();
  }
}  // namespace llarp::dht
