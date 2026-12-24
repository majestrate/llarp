#include <llarp/util/alloc.h>
#include <llarp/dht/messages/gotintro.hpp>

#include <llarp/service/intro.hpp>
#include <llarp/dht/context.hpp>
#include <memory>
#include <llarp/path/path_context.hpp>
#include <llarp/router/abstractrouter.hpp>
#include <llarp/routing/dht_message.hpp>
#include <utility>

namespace llarp::dht
{
  static auto logcat = log::Cat("dht");

  GotIntroMessage::GotIntroMessage(std::vector<service::EncryptedIntroSet> results, uint64_t tx)
      : IMessage({}), found(std::move(results)), txid(tx)
  {}

  runtime::Task<bool>
  GotIntroMessage::HandleMessage(
      llarp_dht_context* ctx, std::vector<std::unique_ptr<IMessage>>& /*replies*/) const
  {
    auto& dht = *ctx->impl;

    for (const auto& introset : found)
    {
      if (!introset.Verify(dht.Now()))
      {
        log::warning(
            logcat,
            "Invalid introset while handling direct GotIntro "
            "from {}",
            From);
        co_return false;
      }
    }
    TXOwner owner(From, txid);

    auto serviceLookup = dht.pendingIntrosetLookups().GetPendingLookupFrom(owner);
    if (serviceLookup)
    {
      if (not found.empty())
      {
        dht.pendingIntrosetLookups().Found(owner, serviceLookup->target, found);
      }
      else
      {
        dht.pendingIntrosetLookups().NotFound(owner, nullptr);
      }
      co_return true;
    }
    log::error(logcat, "no pending TX for GIM from {} txid={}", From, txid);
    co_return false;
  }

  runtime::Task<bool>
  RelayedGotIntroMessage::HandleMessage(
      llarp_dht_context* ctx,
      [[maybe_unused]] std::vector<std::unique_ptr<IMessage>>& replies) const
  {
    // TODO: implement me better?
    auto pathset = ctx->impl->GetRouter()->pathContext().GetLocalPathSet(pathID);
    if (pathset)
    {
      auto copy = std::make_shared<const RelayedGotIntroMessage>(*this);
      co_return pathset->HandleGotIntroMessage(copy);
    }
    log::warning(logcat, "No path for got intro message pathid={}", pathID.ToHex());
    co_return false;
  }

  GotIntroMessage::GotIntroMessage(const Key_t& from) : IMessage(from)
  {}

  GotIntroMessage::GotIntroMessage(const GotIntroMessage& other)
      : IMessage(other.From), found(other.found), txid(other.txid), closer(other.closer)
  {
    version = other.version;
  }

  GotIntroMessage::GotIntroMessage(const Key_t& from, const Key_t& _closer, uint64_t _txid)
      : IMessage(from), txid(_txid), closer(_closer)
  {}

  RelayedGotIntroMessage::RelayedGotIntroMessage() : GotIntroMessage({})
  {}

}  // namespace llarp::dht
