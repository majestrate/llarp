#include <llarp/util/alloc.h>
#include <llarp/dht/message.hpp>
#include <llarp/dht/messages/gothopstats.hpp>

#include <llarp/crypto/crypto.hpp>
#include <llarp/dht/context.hpp>
#include <llarp/path/path.hpp>
#include <llarp/path/path_context.hpp>
#include <llarp/path/pathbuilder.hpp>
#include <llarp/path/pathset.hpp>
#include <llarp/router/abstractrouter.hpp>
#include <llarp/serialize.hpp>
#include <llarp/util/logging.hpp>

#include <array>

namespace llarp::dht
{
  static auto logcat = log::Cat("dht");

  GotHopStatsMessage::GotHopStatsMessage(const Key_t& from) : MessageHeader(from)
  {}

  GotHopStatsMessage::GotHopStatsMessage(
      const Key_t& from, uint64_t id, RouterID fromRouter, std::vector<HopStatsRecord> stats)
      : MessageHeader(from), answerer(std::move(fromRouter)), records(std::move(stats)), txid(id)
  {}

  bool
  GotHopStatsMessage::Sign(const SecretKey& sk)
  {
    if (sk.IsZero())
      return false;
    Z.Zero();
    std::array<byte_t, MAX_MSG_SIZE> tmp{};
    auto storage = std::span<byte_t>{tmp};
    auto buf = storage;
    try
    {
      serialize::Encode(buf, *this);
    }
    catch (const std::exception&)
    {
      return false;
    }
    return CryptoManager::instance()->sign(Z, sk, llarp::span_consumed(storage, buf));
  }

  bool
  GotHopStatsMessage::Verify() const
  {
    if (Z.IsZero() or answerer.IsZero() or not answerer.IsValidIdentity())
      return false;
    for (const auto& record : records)
    {
      if (not record.from.IsValidIdentity() or not record.to.IsValidIdentity()
          or record.from == record.to or (record.from != answerer and record.to != answerer))
        return false;
    }

    auto copy = *this;
    copy.Z.Zero();
    std::array<byte_t, MAX_MSG_SIZE> tmp{};
    auto storage = std::span<byte_t>{tmp};
    auto buf = storage;
    try
    {
      serialize::Encode(buf, copy);
    }
    catch (const std::exception&)
    {
      return false;
    }
    return CryptoManager::instance()->verify(
        PubKey{answerer}, llarp::span_consumed(storage, buf), Z);
  }

  runtime::Task<bool>
  HandleMessage(
      const GotHopStatsMessage& msg,
      llarp_dht_context* ctx,
      [[maybe_unused]] std::vector<Message>& replies)
  {
    auto& dht = *ctx->impl;
    auto* router = dht.GetRouter();
    if (router->IsServiceNode())
      co_return false;

    if (not msg.Verify())
    {
      log::warning(
          logcat, "ignored hop stats reply from {} txid={}: bad signature", msg.answerer, msg.txid);
      co_return true;
    }

    auto& logicActor = router->logicActor();
    RouterID deliveredBy;
    if (not msg.pathID.IsZero())
    {
      auto pathset = router->pathContext().GetLocalPathSet(msg.pathID);
      auto builder = std::dynamic_pointer_cast<path::Builder>(pathset);
      if (not builder)
      {
        log::debug(
            logcat,
            "ignored hop stats reply from {} txid={}: unknown path",
            msg.answerer,
            msg.txid);
        co_return true;
      }
      auto& builderActor = builder->BuilderActor();
      bool found = false;
      const auto endpoint =
          co_await builderActor.invoke(logicActor, [&msg, &builder, &found]() -> RouterID {
            auto path = builder->GetPathByID(msg.pathID);
            if (not path)
              return {};
            found = true;
            return path->Endpoint();
          });
      if (not logicActor.running() or not logicActor.on_actor())
        co_return true;
      if (not found)
      {
        log::debug(
            logcat,
            "ignored hop stats reply from {} txid={}: unknown path",
            msg.answerer,
            msg.txid);
        co_return true;
      }
      deliveredBy = endpoint;
    }
    else
      deliveredBy = msg.From.Router();

    co_await logicActor.invoke([&msg, &deliveredBy, &dht] {
      if (deliveredBy != msg.answerer)
      {
        log::debug(
            logcat,
            "ignored hop stats reply claiming {} delivered by {} txid={}",
            msg.answerer,
            deliveredBy,
            msg.txid);
        return;
      }

      const TXOwner owner(Key_t{msg.answerer}, msg.txid);
      if (not dht.pendingHopStatsLookups().HasPendingLookupFrom(owner))
      {
        log::debug(logcat, "ignored hop stats reply from {} txid={}", msg.answerer, msg.txid);
        return;
      }

      if (msg.records.empty())
        dht.pendingHopStatsLookups().NotFound(owner, nullptr);
      else
        dht.pendingHopStatsLookups().Found(owner, msg.answerer, msg.records);
    });
    co_return true;
  }
}  // namespace llarp::dht
