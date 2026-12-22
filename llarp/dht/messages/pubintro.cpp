#include <llarp/util/alloc.h>
#include <llarp/dht/messages/pubintro.hpp>

#include <llarp/dht/context.hpp>
#include <llarp/dht/messages/gotintro.hpp>
#include <llarp/router/abstractrouter.hpp>
#include <llarp/routing/dht_message.hpp>
#include <llarp/nodedb.hpp>

#include <llarp/tooling/dht_event.hpp>

namespace llarp::dht
{
  const uint64_t PublishIntroMessage::MaxPropagationDepth = 5;
  PublishIntroMessage::~PublishIntroMessage() = default;

  runtime::Task<bool>
  PublishIntroMessage::HandleMessage(
      llarp_dht_context* ctx, std::vector<std::unique_ptr<IMessage>>& replies) const
  {
    const auto now = ctx->impl->Now();
    const llarp::dht::Key_t addr{introset.derivedSigningKey.data()};

    auto& dht = *ctx->impl;
    if (!introset.Verify(now))
    {
      llarp::LogWarn("Received PublishIntroMessage with invalid introset: ", introset);
      // don't propogate or store
      replies.emplace_back(new GotIntroMessage({}, txID));
      co_return true;
    }

    if (introset.IsExpired(now + llarp::service::MAX_INTROSET_TIME_DELTA))
    {
      // don't propogate or store
      llarp::LogWarn("Received PublishIntroMessage with expired Introset: ", introset);
      replies.emplace_back(new GotIntroMessage({}, txID));
      co_return true;
    }

    // identify closest 4 routers
    auto closestRCs =
        co_await dht.GetRouter()->nodedb()->FindManyClosestTo(addr, IntroSetStorageRedundancy);
    if (not co_await dht.GetRouter()->logicActor().schedule())
      co_return false;
    if (closestRCs.size() != IntroSetStorageRedundancy)
    {
      llarp::LogWarn("Received PublishIntroMessage but only know ", closestRCs.size(), " nodes");
      replies.emplace_back(new GotIntroMessage({}, txID));
      co_return true;
    }

    const auto& us = dht.OurKey();

    // function to identify the closest 4 routers we know of for this introset
    auto propagateIfNotUs = [&](size_t index) {
      assert(index < IntroSetStorageRedundancy);

      const auto& rc = closestRCs[index];
      const Key_t peer{rc.pubkey};

      if (peer == us)
      {
        llarp::LogInfo("we are peer ", index, " so storing instead of propagating");

        dht.services()->PutNode(introset);
        replies.emplace_back(new GotIntroMessage({introset}, txID));
      }
      else
      {
        llarp::LogInfo("propagating to peer ", index);
        if (relayed)
        {
          dht.PropagateLocalIntroSet(pathID, txID, introset, peer, 0);
        }
        else
        {
          dht.PropagateIntroSetTo(From, txID, introset, peer, 0);
        }
      }
    };

    if (relayed)
    {
      if (relayOrder >= IntroSetStorageRedundancy)
      {
        llarp::LogWarn("Received PublishIntroMessage with invalid relayOrder: ", relayOrder);
        replies.emplace_back(new GotIntroMessage({}, txID));
        co_return true;
      }

      llarp::LogInfo("Relaying PublishIntroMessage for ", addr, ", txid=", txID);

      propagateIfNotUs(relayOrder);
    }
    else
    {
      int candidateNumber = -1;
      int index = 0;
      for (const auto& rc : closestRCs)
      {
        if (rc.pubkey == dht.OurKey())
        {
          candidateNumber = index;
          break;
        }
        ++index;
      }

      if (candidateNumber >= 0)
      {
        LogInfo(
            "Received PubIntro for ",
            addr,
            ", txid=",
            txID,
            " and we are candidate ",
            candidateNumber);
        dht.services()->PutNode(introset);
        replies.emplace_back(new GotIntroMessage({introset}, txID));
      }
      else
      {
        LogWarn(
            "!!! Received PubIntro with relayed==false but we aren't"
            " candidate, intro derived key: ",
            addr,
            ", txid=",
            txID,
            ", message from: ",
            From);
      }
    }

    co_return true;
  }

}  // namespace llarp::dht
