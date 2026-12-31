#include <llarp/util/alloc.h>
#include <llarp/dht/message.hpp>
#include <llarp/dht/messages/pubintro.hpp>

#include <llarp/dht/context.hpp>
#include <llarp/dht/messages/gotintro.hpp>
#include <llarp/nodedb.hpp>
#include <llarp/router/abstractrouter.hpp>
#include <llarp/routing/dht_message.hpp>

namespace llarp::dht
{
  static auto logcat = log::Cat("dht");

  const uint64_t PublishIntroMessage::MaxPropagationDepth = 5;

  runtime::Task<bool>
  HandleMessage(
      const PublishIntroMessage& msg, llarp_dht_context* ctx, std::vector<Message>& replies)
  {
    const auto now = ctx->impl->Now();
    const llarp::dht::Key_t addr{msg.introset.derivedSigningKey.data()};

    auto& dht = *ctx->impl;
    if (!msg.introset.Verify(now))
    {
      log::warning(logcat, "Received PublishIntroMessage with invalid introset: {}", msg.introset);
      // don't propogate or store
      replies.emplace_back(GotIntroMessage({}, msg.txID));
      co_return true;
    }

    if (msg.introset.IsExpired(now + llarp::service::MAX_INTROSET_TIME_DELTA))
    {
      // don't propogate or store
      log::warning(logcat, "Received PublishIntroMessage with expired Introset: {}", msg.introset);
      replies.emplace_back(GotIntroMessage({}, msg.txID));
      co_return true;
    }

    // identify closest 4 routers
    auto closestRCs =
        co_await dht.GetRouter()->nodedb()->FindManyClosestTo(addr, IntroSetStorageRedundancy);
    auto& logicActor = dht.GetRouter()->logicActor();
    co_return co_await logicActor.invoke([&msg, &closestRCs, &replies, &dht, &addr] {
      if (closestRCs.size() != IntroSetStorageRedundancy)
      {
        log::warning(
            logcat, "Received PublishIntroMessage but only know {} nodes", closestRCs.size());
        replies.emplace_back(GotIntroMessage({}, msg.txID));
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

          dht.services()->PutNode(msg.introset);
          replies.emplace_back(GotIntroMessage({msg.introset}, msg.txID));
        }
        else
        {
          log::info(logcat, "propagating to peer {}", index);
          if (msg.relayed)
          {
            dht.PropagateLocalIntroSet(msg.pathID, msg.txID, msg.introset, peer, 0);
          }
          else
          {
            dht.PropagateIntroSetTo(msg.From, msg.txID, msg.introset, peer, 0);
          }
        }
      };

      if (msg.relayed)
      {
        if (msg.relayOrder >= IntroSetStorageRedundancy)
        {
          log::warning(
              logcat, "Received PublishIntroMessage with invalid relayOrder: {}", msg.relayOrder);
          replies.emplace_back(GotIntroMessage({}, msg.txID));
          return true;
        }

        log::info(logcat, "Relaying PublishIntroMessage for {}, txid={}", addr, msg.txID);

        propagateIfNotUs(msg.relayOrder);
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
              msg.txID,
              candidateNumber);
          dht.services()->PutNode(msg.introset);
          replies.emplace_back(GotIntroMessage({msg.introset}, msg.txID));
        }
        else
        {
          log::warning(
              logcat,
              "!!! Received PubIntro with relayed==false but we aren't"
              " candidate, intro derived key: {}, txid={}, message from: {}",
              addr,
              msg.txID,
              msg.From);
        }
      }

      return true;
    });
  }

  PublishIntroMessage::PublishIntroMessage(const Key_t& from, bool relayed_)
      : MessageHeader(from), relayed(relayed_)
  {}

  PublishIntroMessage::PublishIntroMessage(
      const llarp::service::EncryptedIntroSet& introset_,
      uint64_t tx,
      bool relayed_,
      uint64_t relayOrder_)
      : MessageHeader{}, introset(introset_), relayed(relayed_), relayOrder(relayOrder_), txID(tx)
  {}
}  // namespace llarp::dht
