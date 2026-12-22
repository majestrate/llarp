#include <llarp/util/alloc.h>
#include <llarp/dht/serviceaddresslookup.hpp>

#include <llarp/dht/context.hpp>
#include <llarp/dht/messages/findintro.hpp>
#include <llarp/dht/messages/gotintro.hpp>
#include <utility>

namespace llarp::dht
{
  static auto logcat = log::Cat("dht");

  ServiceAddressLookup::ServiceAddressLookup(
      const TXOwner& asker, const Key_t& addr, AbstractContext* ctx, uint32_t order)
      : TX<TXOwner, service::EncryptedIntroSet>(asker, asker, ctx)
      , location(addr)
      , relayOrder(order)
  {
    peersAsked.insert(ctx->OurKey());
  }

  bool
  ServiceAddressLookup::Validate(const service::EncryptedIntroSet& value) const
  {
    if (!value.Verify(parent->Now()))
    {
      log::warning(logcat, "Got invalid introset from service lookup");
      return false;
    }
    if (value.derivedSigningKey != location)
    {
      log::warning(logcat, "got introset with wrong target from service lookup");
      return false;
    }
    return true;
  }

  void
  ServiceAddressLookup::Start(const TXOwner& peer)
  {
    parent->DHTSendTo(peer.node.Router(), new FindIntroMessage(peer.txid, location, relayOrder));
  }

  runtime::Task<void>
  ServiceAddressLookup::SendReply()
  {
    // get newest introset
    if (valuesFound.size())
    {
      llarp::service::EncryptedIntroSet found;
      for (const auto& introset : valuesFound)
      {
        if (found.OtherIsNewer(introset))
          found = introset;
      }
      valuesFound.clear();
      valuesFound.emplace_back(found);
    }
    parent->DHTSendTo(whoasked.node.Router(), new GotIntroMessage(valuesFound, whoasked.txid));
    co_return;
  }
}  // namespace llarp::dht
