#include <llarp/util/alloc.h>
#include <llarp/dht/context.hpp>
#include <llarp/dht/messages/gotrouter.hpp>

#include <memory>
#include <llarp/path/path_context.hpp>
#include <llarp/router/abstractrouter.hpp>
#include <llarp/router/i_rc_lookup_handler.hpp>

namespace llarp::dht
{
  static auto logcat = log::Cat("dht");

  GotRouterMessage::~GotRouterMessage() = default;

  runtime::Task<bool>
  GotRouterMessage::HandleMessage(
      llarp_dht_context* ctx,
      [[maybe_unused]] std::vector<std::unique_ptr<IMessage>>& replies) const
  {
    auto& dht = *ctx->impl;
    if (relayed)
    {
      auto pathset = ctx->impl->GetRouter()->pathContext().GetLocalPathSet(pathID);
      auto copy = std::make_shared<const GotRouterMessage>(*this);
      co_return pathset && pathset->HandleGotRouterMessage(copy);
    }
    // not relayed
    const TXOwner owner(From, txid);

    if (dht.pendingExploreLookups().HasPendingLookupFrom(owner))
    {
      log::debug(logcat, "got {} results in GRM for explore", nearKeys.size());
      if (nearKeys.size() > MaxNearKeys)
      {
        log::warning(logcat, "rejecting explore GRM with {} near keys", nearKeys.size());
        co_return false;
      }
      if (nearKeys.empty())
        dht.pendingExploreLookups().NotFound(owner, closerTarget);
      else
      {
        dht.pendingExploreLookups().Found(owner, From.Router(), nearKeys);
      }
      co_return true;
    }
    // not explore lookup
    if (dht.pendingRouterLookups().HasPendingLookupFrom(owner))
    {
      log::debug(logcat, "got {} results in GRM for lookup", foundRCs.size());
      if (foundRCs.empty())
        dht.pendingRouterLookups().NotFound(owner, closerTarget);
      else if (foundRCs[0].pubkey.IsZero())
        co_return false;
      else
        dht.pendingRouterLookups().Found(owner, foundRCs[0].pubkey, foundRCs);
      co_return true;
    }
    // store if valid
    for (const auto& rc : foundRCs)
    {
      if (not co_await dht.GetRouter()->rcLookupHandler().CheckRC(rc))
        co_return false;
      if (txid == 0)  // txid == 0 on gossip
      {
        auto* router = dht.GetRouter();
        router->GossipRCIfNeeded(rc);
      }
    }
    co_return true;
  }

  GotRouterMessage::GotRouterMessage(const Key_t& from, bool tunneled)
      : IMessage(from), relayed(tunneled)
  {}

  GotRouterMessage::GotRouterMessage(
      const Key_t& from, uint64_t id, const std::vector<RouterContact>& results, bool tunneled)
      : IMessage(from), foundRCs(results), txid(id), relayed(tunneled)
  {}

  GotRouterMessage::GotRouterMessage(
      const Key_t& from, const Key_t& closer, uint64_t id, bool tunneled)
      : IMessage(from), closerTarget(new Key_t(closer)), txid(id), relayed(tunneled)
  {}

  GotRouterMessage::GotRouterMessage(uint64_t id, std::vector<RouterID> _near, bool tunneled)
      : IMessage({}), nearKeys(std::move(_near)), txid(id), relayed(tunneled)
  {}

  GotRouterMessage::GotRouterMessage(const RouterContact rc) : IMessage({}), foundRCs({rc}), txid(0)
  {
    version = llarp::constants::proto_version;
  }

  GotRouterMessage::GotRouterMessage(const GotRouterMessage& other)
      : IMessage(other.From)
      , foundRCs(other.foundRCs)
      , nearKeys(other.nearKeys)
      , closerTarget(copy_or_nullptr(other.closerTarget))
      , txid(other.txid)
      , relayed(other.relayed)
  {
    version = other.version;
  }
}  // namespace llarp::dht
