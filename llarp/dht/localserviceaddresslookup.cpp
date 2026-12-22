#include <llarp/util/alloc.h>
#include <llarp/dht/localserviceaddresslookup.hpp>

#include <llarp/dht/context.hpp>
#include <llarp/dht/messages/gotintro.hpp>
#include <llarp/path/path_context.hpp>
#include <llarp/router/abstractrouter.hpp>
#include <llarp/routing/dht_message.hpp>
#include <llarp/util/logging.hpp>

namespace llarp::dht
{
  static auto logcat = log::Cat("dht");

  LocalServiceAddressLookup::LocalServiceAddressLookup(
      const PathID_t& pathid,
      uint64_t txid,
      uint64_t relayOrder,
      const Key_t& addr,
      AbstractContext* ctx,
      [[maybe_unused]] const Key_t& askpeer)
      : ServiceAddressLookup(TXOwner{ctx->OurKey(), txid}, addr, ctx, relayOrder), localPath(pathid)
  {}

  runtime::Task<void>
  LocalServiceAddressLookup::SendReply()
  {
    auto path =
        parent->GetRouter()->pathContext().GetByUpstream(parent->OurKey().Router(), localPath);
    if (!path)
    {
      log::warning(
          logcat,
          "did not send reply for relayed dht request, no such local path "
          "for pathid={}",
          localPath.ToHex());
      co_return;
    }
    // pick newest if we have more than 1 result
    if (valuesFound.size())
    {
      service::EncryptedIntroSet found;
      for (const auto& introset : valuesFound)
      {
        if (found.OtherIsNewer(introset))
          found = introset;
      }
      valuesFound.clear();
      valuesFound.emplace_back(found);
    }
    routing::DHTMessage msg;
    msg.M.emplace_back(new GotIntroMessage(valuesFound, whoasked.txid));
    if (not co_await path->SendRoutingMessage(msg, parent->GetRouter()))
    {
      log::warning(
          logcat,
          "failed to send routing message when informing result of dht "
          "request, pathid={}",
          localPath.ToHex());
    }
  }
}  // namespace llarp::dht
