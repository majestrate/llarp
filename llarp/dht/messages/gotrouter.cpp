#include <llarp/util/alloc.h>
#include <llarp/dht/context.hpp>
#include "gotrouter.hpp"

#include <memory>
#include <llarp/path/path_context.hpp>
#include <llarp/router/abstractrouter.hpp>
#include <llarp/router/i_rc_lookup_handler.hpp>
#include <llarp/tooling/rc_event.hpp>

namespace llarp::dht
{
  GotRouterMessage::~GotRouterMessage() = default;

  bool
  GotRouterMessage::BEncode(std::span<byte_t>& buf) const
  {
    if (not bencode_start_dict(buf))
      return false;

    // message type
    if (not BEncodeWriteDictMsgType(buf, "A", "S"))
      return false;

    if (closerTarget)
    {
      if (not BEncodeWriteDictEntry("K", *closerTarget, buf))
        return false;
    }

    // near
    if (not nearKeys.empty())
    {
      if (not BEncodeWriteDictList("N", nearKeys, buf))
        return false;
    }

    if (not BEncodeWriteDictList("R", foundRCs, buf))
      return false;

    // txid
    if (not BEncodeWriteDictInt("T", txid, buf))
      return false;

    // version
    if (not BEncodeWriteDictInt("V", version, buf))
      return false;

    return bencode_end(buf);
  }

  bool
  GotRouterMessage::DecodeKey(std::span<const byte_t> key, std::span<const byte_t>& val)
  {
    if (llarp::span_starts_with(key, "K"))
    {
      if (closerTarget)  // duplicate key?
        return false;
      closerTarget = std::make_unique<dht::Key_t>();
      return closerTarget->BDecode(val);
    }
    if (llarp::span_starts_with(key, "N"))
    {
      return BEncodeReadList(nearKeys, val);
    }
    if (llarp::span_starts_with(key, "R"))
    {
      return BEncodeReadList(foundRCs, val);
    }
    if (llarp::span_starts_with(key, "T"))
    {
      return bencode_read_integer(val, &txid);
    }
    bool read = false;
    if (!BEncodeMaybeVerifyVersion("V", version, llarp::constants::proto_version, read, key, val))
      return false;

    return read;
  }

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
      LogDebug("got ", nearKeys.size(), " results in GRM for explore");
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
      LogDebug("got ", foundRCs.size(), " results in GRM for lookup");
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
}  // namespace llarp::dht
