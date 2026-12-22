#include <llarp/util/alloc.h>
#include <llarp/dht/messages/gotintro.hpp>

#include <llarp/service/intro.hpp>
#include <llarp/dht/context.hpp>
#include <memory>
#include <llarp/path/path_context.hpp>
#include <llarp/router/abstractrouter.hpp>
#include <llarp/routing/dht_message.hpp>
#include <llarp/tooling/dht_event.hpp>
#include <utility>

namespace llarp::dht
{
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
        LogWarn(
            "Invalid introset while handling direct GotIntro "
            "from ",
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
    LogError("no pending TX for GIM from ", From, " txid=", txid);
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
    LogWarn("No path for got intro message pathid=", pathID.ToHex());
    co_return false;
  }

}  // namespace llarp::dht
