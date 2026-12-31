#include <llarp/util/alloc.h>
#include <llarp/dht/messages/pubintro.hpp>

#include <llarp/dht/context.hpp>
#include <llarp/dht/messages/gotintro.hpp>
#include <llarp/router/abstractrouter.hpp>
#include <llarp/routing/dht_message.hpp>
#include <llarp/nodedb.hpp>

namespace llarp::dht
{
  static auto logcat = log::Cat("dht");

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
      log::warning(logcat, "Received PublishIntroMessage with invalid introset: {}", introset);
      // don't propogate or store
      replies.emplace_back(new GotIntroMessage({}, txID));
      co_return true;
    }

    if (introset.IsExpired(now + llarp::service::MAX_INTROSET_TIME_DELTA))
    {
      // don't propogate or store
      log::warning(logcat, "Received PublishIntroMessage with expired Introset: {}", introset);
      replies.emplace_back(new GotIntroMessage({}, txID));
      co_return true;
    }

    // identify closest 4 routers
    auto closestRCs =
        co_await dht.GetRouter()->nodedb()->FindManyClosestTo(addr, IntroSetStorageRedundancy);
    auto& logicActor = dht.GetRouter()->logicActor();
    co_return co_await logicActor.invoke([this, &closestRCs, &replies, &dht, &addr] {
      if (closestRCs.size() != IntroSetStorageRedundancy)
      {
        log::warning(
            logcat, "Received PublishIntroMessage but only know {} nodes", closestRCs.size());
        replies.emplace_back(new GotIntroMessage({}, txID));
        return true;
      }

      const auto& us = dht.OurKey();

      // function to identify the closest 4 routers we know of for this introset
      auto propagateIfNotUs = [&](size_t index) {
        assert(index < IntroSetStorageRedundancy);

        const auto& rc = closestRCs[index];
        const Key_t peer{rc.pubkey};

        if (peer == us)
        {
          log::info(logcat, "we are peer {} so storing instead of propagating", index);

          dht.services()->PutNode(introset);
          replies.emplace_back(new GotIntroMessage({introset}, txID));
        }
        else
        {
          log::info(logcat, "propagating to peer {}", index);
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
          log::warning(
              logcat, "Received PublishIntroMessage with invalid relayOrder: {}", relayOrder);
          replies.emplace_back(new GotIntroMessage({}, txID));
          return true;
        }

        log::info(logcat, "Relaying PublishIntroMessage for {}, txid={}", addr, txID);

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
          log::info(
              logcat,
              "Received PubIntro for {}, txid={} and we are candidate {}",
              addr,
              txID,
              candidateNumber);
          dht.services()->PutNode(introset);
          replies.emplace_back(new GotIntroMessage({introset}, txID));
        }
        else
        {
          log::warning(
              logcat,
              "!!! Received PubIntro with relayed==false but we aren't"
              " candidate, intro derived key: {}, txid={}, message from: {}",
              addr,
              txID,
              From);
        }
      }

      return true;
    });
  }

  PublishIntroMessage::PublishIntroMessage(const Key_t& from, bool relayed_)
      : IMessage(from), relayed(relayed_)
  {}

  PublishIntroMessage::PublishIntroMessage(
      const llarp::service::EncryptedIntroSet& introset_,
      uint64_t tx,
      bool relayed_,
      uint64_t relayOrder_)
      : IMessage({}), introset(introset_), relayed(relayed_), relayOrder(relayOrder_), txID(tx)
  {}

}  // namespace llarp::dht
