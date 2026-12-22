#include <llarp/util/alloc.h>
#include <llarp/dht/publishservicejob.hpp>

#include <llarp/dht/context.hpp>
#include <llarp/dht/messages/pubintro.hpp>
#include <llarp/dht/messages/gotintro.hpp>
#include <llarp/path/path_context.hpp>
#include <llarp/routing/dht_message.hpp>
#include <llarp/router/abstractrouter.hpp>

#include <utility>
namespace llarp::dht
{
  static auto logcat = log::Cat("dht");

  PublishServiceJob::PublishServiceJob(
      const TXOwner& asker,
      const service::EncryptedIntroSet& introset_,
      AbstractContext* ctx,
      uint64_t relayOrder_)
      : TX<TXOwner, service::EncryptedIntroSet>(asker, asker, ctx)
      , relayOrder(relayOrder_)
      , introset(introset_)
  {}

  bool
  PublishServiceJob::Validate(const service::EncryptedIntroSet& value) const
  {
    if (value.derivedSigningKey != introset.derivedSigningKey)
    {
      log::warning(logcat, "publish introset acknowledgement acked a different service");
      return false;
    }
    const llarp_time_t now = llarp::time_now_ms();
    return value.Verify(now);
  }

  void
  PublishServiceJob::Start(const TXOwner& peer)
  {
    parent->DHTSendTo(
        peer.node.Router(), new PublishIntroMessage(introset, peer.txid, false, relayOrder));
  }

  runtime::Task<void>
  PublishServiceJob::SendReply()
  {
    parent->DHTSendTo(whoasked.node.Router(), new GotIntroMessage({introset}, whoasked.txid));
    co_return;
  }

  LocalPublishServiceJob::LocalPublishServiceJob(
      const TXOwner& peer,
      const PathID_t& fromID,
      uint64_t _txid,
      const service::EncryptedIntroSet& introset,
      AbstractContext* ctx,
      uint64_t relayOrder)
      : PublishServiceJob(peer, introset, ctx, relayOrder), localPath(fromID), txid(_txid)
  {}

  runtime::Task<void>
  LocalPublishServiceJob::SendReply()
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
    routing::DHTMessage msg;
    msg.M.emplace_back(new GotIntroMessage({introset}, txid));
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
