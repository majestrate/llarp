#include <llarp/util/alloc.h>
#include <llarp/dht/context.hpp>
#include <llarp/dht/message.hpp>
#include <llarp/dht/messages/gotrouter.hpp>

#include <llarp/path/path_context.hpp>
#include <llarp/router/abstractrouter.hpp>
#include <llarp/router/i_rc_lookup_handler.hpp>

#include <memory>

namespace llarp::dht
{
  static auto logcat = log::Cat("dht");

  runtime::Task<bool>
  HandleMessage(
      const GotRouterMessage& msg,
      llarp_dht_context* ctx,
      [[maybe_unused]] std::vector<Message>& replies)
  {
    auto& dht = *ctx->impl;
    if (msg.relayed)
    {
      auto pathset = ctx->impl->GetRouter()->pathContext().GetLocalPathSet(msg.pathID);
      auto copy = std::make_shared<const GotRouterMessage>(msg);
      co_return pathset && pathset->HandleGotRouterMessage(copy);
    }
    // not relayed
    const TXOwner owner(msg.From, msg.txid);

    if (dht.pendingExploreLookups().HasPendingLookupFrom(owner))
    {
      log::debug(logcat, "got {} results in GRM for explore", msg.nearKeys.size());
      if (msg.nearKeys.empty())
        dht.pendingExploreLookups().NotFound(owner, msg.closerTarget);
      else
      {
        dht.pendingExploreLookups().Found(owner, msg.From.Router(), msg.nearKeys);
      }
      co_return true;
    }
    // not explore lookup
    if (const auto* lookup = dht.pendingRouterLookups().GetPendingLookupFrom(owner))
    {
      log::debug(logcat, "got {} results in GRM for lookup", msg.foundRCs.size());
      if (msg.foundRCs.empty())
        dht.pendingRouterLookups().NotFound(owner, msg.closerTarget);
      else if (msg.foundRCs[0].pubkey.IsZero())
        co_return false;
      else
      {
        const auto target = lookup->target;
        dht.pendingRouterLookups().Found(owner, target, msg.foundRCs);
      }
      co_return true;
    }
    // store if valid
    for (const auto& rc : msg.foundRCs)
    {
      if (not co_await dht.GetRouter()->rcLookupHandler().CheckRC(rc))
        co_return false;
      if (msg.txid == 0)  // txid == 0 on gossip
      {
        auto* router = dht.GetRouter();
        router->GossipRCIfNeeded(rc);
      }
    }
    co_return true;
  }

  GotRouterMessage::GotRouterMessage(const Key_t& from, bool tunneled)
      : MessageHeader(from), relayed(tunneled)
  {}

  GotRouterMessage::GotRouterMessage(
      const Key_t& from, uint64_t id, const std::vector<RouterContact>& results, bool tunneled)
      : MessageHeader(from), foundRCs(results), txid(id), relayed(tunneled)
  {}

  GotRouterMessage::GotRouterMessage(
      const Key_t& from, const Key_t& closer, uint64_t id, bool tunneled)
      : MessageHeader(from), closerTarget(new Key_t(closer)), txid(id), relayed(tunneled)
  {}

  GotRouterMessage::GotRouterMessage(uint64_t id, std::vector<RouterID> _near, bool tunneled)
      : MessageHeader{}, nearKeys(std::move(_near)), txid(id), relayed(tunneled)
  {}

  GotRouterMessage::GotRouterMessage(const RouterContact rc)
      : MessageHeader{}, foundRCs({rc}), txid(0)
  {
    version = llarp::constants::proto_version;
  }

  GotRouterMessage::GotRouterMessage(const GotRouterMessage& other)
      : MessageHeader(other.From)
      , foundRCs(other.foundRCs)
      , nearKeys(other.nearKeys)
      , closerTarget(copy_or_nullptr(other.closerTarget))
      , txid(other.txid)
      , relayed(other.relayed)
  {
    version = other.version;
  }
}  // namespace llarp::dht
