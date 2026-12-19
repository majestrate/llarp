#include <llarp/util/alloc.h>
#include "findrouter.hpp"

#include <llarp/dht/context.hpp>
#include "gotrouter.hpp"
#include <llarp/nodedb.hpp>
#include <llarp/path/path_context.hpp>
#include <llarp/router/abstractrouter.hpp>
#include <llarp/routing/dht_message.hpp>

#include <llarp/tooling/dht_event.hpp>
#include <algorithm>

namespace llarp::dht
{
  runtime::Task<bool>
  RelayedFindRouterMessage::HandleMessage(
      llarp_dht_context* ctx, std::vector<std::unique_ptr<IMessage>>& replies) const
  {
    auto& dht = *ctx->impl;
    /// lookup for us, send an immeidate reply
    const Key_t us = dht.OurKey();
    const Key_t k{targetKey};
    if (k == us)
    {
      auto path = dht.GetRouter()->pathContext().GetByUpstream(targetKey, pathID);
      if (path)
      {
        replies.emplace_back(new GotRouterMessage(k, txid, {dht.GetRouter()->rc()}, false));
        co_return true;
      }
      co_return false;
    }

    Key_t peer;
    // check if we know this in our nodedb first
    if (not dht.GetRouter()->SessionToRouterAllowed(targetKey))
    {
      // explicitly disallowed by network
      replies.emplace_back(new GotRouterMessage(k, txid, {}, false));
      co_return true;
    }
    // check netdb
    const auto now = dht.Now();
    const auto rc = co_await dht.GetRouter()->nodedb()->FindClosestTo(k);
    if (not co_await dht.GetRouter()->logicActor().schedule())
      co_return false;
    if (rc.pubkey == targetKey and not rc.IsExpired(now) and not rc.ExpiresSoon(now))
    {
      replies.emplace_back(new GotRouterMessage(k, txid, {rc}, false));
      co_return true;
    }
    peer = Key_t(rc.pubkey);
    // lookup if we don't have it in our nodedb or it is expiring/expired
    dht.LookupRouterForPath(targetKey, txid, pathID, peer);
    co_return true;
  }

  FindRouterMessage::~FindRouterMessage() = default;

  bool
  FindRouterMessage::BEncode(std::span<byte_t>& buf) const
  {
    if (!bencode_start_dict(buf))
      return false;

    // message type
    if (!bencode_write_bytestring(buf, "A", 1))
      return false;
    if (!bencode_write_bytestring(buf, "R", 1))
      return false;

    // exploritory or not?
    if (!bencode_write_bytestring(buf, "E", 1))
      return false;
    if (!bencode_write_uint64(buf, exploritory ? 1 : 0))
      return false;

    // iterative or not?
    if (!bencode_write_bytestring(buf, "I", 1))
      return false;
    if (!bencode_write_uint64(buf, iterative ? 1 : 0))
      return false;

    // key
    if (!bencode_write_bytestring(buf, "K", 1))
      return false;
    if (!bencode_write_bytestring(buf, targetKey.data(), targetKey.size()))
      return false;

    // txid
    if (!bencode_write_bytestring(buf, "T", 1))
      return false;
    if (!bencode_write_uint64(buf, txid))
      return false;

    // version
    if (!bencode_write_bytestring(buf, "V", 1))
      return false;
    if (!bencode_write_uint64(buf, version))
      return false;

    return bencode_end(buf);
  }

  bool
  FindRouterMessage::DecodeKey(std::span<const byte_t> key, std::span<const byte_t>& val)
  {
    std::span<const byte_t> strbuf;

    if (llarp::span_starts_with(key, "E"))
    {
      uint64_t result;
      if (!bencode_read_integer(val, &result))
        return false;

      exploritory = result != 0;
      return true;
    }

    if (llarp::span_starts_with(key, "I"))
    {
      uint64_t result;
      if (!bencode_read_integer(val, &result))
        return false;

      iterative = result != 0;
      return true;
    }
    if (llarp::span_starts_with(key, "K"))
    {
      if (!bencode_read_string(val, strbuf))
        return false;
      if (strbuf.size() != targetKey.size())
        return false;

      std::ranges::copy(strbuf, targetKey.begin());
      return true;
    }
    if (llarp::span_starts_with(key, "T"))
    {
      return bencode_read_integer(val, &txid);
    }
    if (llarp::span_starts_with(key, "V"))
    {
      return bencode_read_integer(val, &version);
    }
    return false;
  }

  runtime::Task<bool>
  FindRouterMessage::HandleMessage(
      llarp_dht_context* ctx, std::vector<std::unique_ptr<IMessage>>& replies) const
  {
    auto& dht = *ctx->impl;

    if (!dht.AllowTransit())
    {
      llarp::LogWarn("Got DHT lookup from ", From, " when we are not allowing dht transit");
      co_return false;
    }
    if (dht.pendingRouterLookups().HasPendingLookupFrom({From, txid}))
    {
      llarp::LogWarn("Duplicate FRM from ", From.ToHex(), " txid=", txid);
      co_return false;
    }
    RouterContact found;
    if (targetKey.IsZero())
    {
      llarp::LogError("invalid FRM from ", From.ToHex(), " key is zero");
      co_return false;
    }
    const Key_t k(targetKey);
    if (exploritory)
      co_return dht.HandleExploritoryRouterLookup(From, txid, targetKey, replies);
    co_await dht.LookupRouterRelayed(From, txid, k, !iterative, replies);
    co_return true;
  }
}  // namespace llarp::dht
