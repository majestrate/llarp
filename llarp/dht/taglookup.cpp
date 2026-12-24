#include <llarp/util/alloc.h>
#include <llarp/dht/messages/findintro.hpp>
#include <llarp/dht/taglookup.hpp>

#include <llarp/dht/context.hpp>
#include <llarp/dht/messages/gotintro.hpp>

namespace llarp::dht
{
  static auto logcat = log::Cat("dht");

  bool
  TagLookup::Validate(const service::EncryptedIntroSet& introset) const
  {
    if (!introset.Verify(parent->Now()))
    {
      log::warning(logcat, "got invalid introset from tag lookup");
      return false;
    }
    if (not introset.topic)
      return false;
    if (*introset.topic != target)
    {
      log::warning(logcat, "got introset with mismatched topic in tag lookup");
      return false;
    }
    return true;
  }

  void
  TagLookup::Start(const TXOwner& peer)
  {
    parent->DHTSendTo(peer.node.Router(), new FindIntroMessage(target, peer.txid));
  }

  runtime::Task<void>
  TagLookup::SendReply()
  {
    parent->DHTSendTo(whoasked.node.Router(), new GotIntroMessage({}, whoasked.txid));
    co_return;
  }

  TagLookup::TagLookup(
      const TXOwner& asker, const service::Tag& tag, AbstractContext* ctx, uint64_t recursion)
      : TX<service::Tag, service::EncryptedIntroSet>(asker, tag, ctx), recursionDepth(recursion)
  {}
}  // namespace llarp::dht
