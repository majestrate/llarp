#include <llarp/util/alloc.h>
#include <llarp/dht/message.hpp>
#include <llarp/dht/messages/gotintro.hpp>

#include <llarp/dht/context.hpp>
#include <llarp/path/path_context.hpp>
#include <llarp/router/abstractrouter.hpp>
#include <llarp/routing/dht_message.hpp>
#include <llarp/service/intro.hpp>

#include <memory>
#include <utility>

namespace llarp::dht
{
  static auto logcat = log::Cat("dht");

  GotIntroMessage::GotIntroMessage(std::vector<service::EncryptedIntroSet> results, uint64_t tx)
      : MessageHeader{}, found(std::move(results)), txid(tx)
  {}

  runtime::Task<bool>
  HandleMessage(
      const GotIntroMessage& msg,
      llarp_dht_context* ctx,
      [[maybe_unused]] std::vector<Message>& replies)
  {
    if (msg.relayed)
    {
      auto pathset = ctx->impl->GetRouter()->pathContext().GetLocalPathSet(msg.pathID);
      if (pathset)
      {
        auto copy = std::make_shared<const GotIntroMessage>(msg);
        co_return pathset->HandleGotIntroMessage(copy);
      }
      log::warning(logcat, "No path for got intro message pathid={}", msg.pathID.ToHex());
      co_return false;
    }

    auto& dht = *ctx->impl;

    for (const auto& introset : msg.found)
    {
      if (!introset.Verify(dht.Now()))
      {
        log::warning(
            logcat,
            "Invalid introset while handling direct GotIntro "
            "from {}",
            msg.From);
        co_return false;
      }
    }
    TXOwner owner(msg.From, msg.txid);

    auto serviceLookup = dht.pendingIntrosetLookups().GetPendingLookupFrom(owner);
    if (serviceLookup)
    {
      if (not msg.found.empty())
      {
        dht.pendingIntrosetLookups().Found(owner, serviceLookup->target, msg.found);
      }
      else
      {
        dht.pendingIntrosetLookups().NotFound(owner, nullptr);
      }
      co_return true;
    }
    log::error(logcat, "no pending TX for GIM from {} txid={}", msg.From, msg.txid);
    co_return false;
  }

  GotIntroMessage::GotIntroMessage(const Key_t& from, bool relayed_)
      : MessageHeader(from), relayed(relayed_)
  {}

  GotIntroMessage::GotIntroMessage(const GotIntroMessage& other)
      : MessageHeader(other.From)
      , found(other.found)
      , txid(other.txid)
      , closer(other.closer)
      , relayed(other.relayed)
  {
    version = other.version;
  }

  GotIntroMessage::GotIntroMessage(const Key_t& from, const Key_t& _closer, uint64_t _txid)
      : MessageHeader(from), txid(_txid), closer(_closer)
  {}
}  // namespace llarp::dht
