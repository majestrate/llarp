#ifndef LLARP_DHT_PUBLISHSERVICEJOB
#define LLARP_DHT_PUBLISHSERVICEJOB

#include <llarp/dht/tx.hpp>
#include <llarp/dht/txowner.hpp>
#include <llarp/service/address.hpp>
#include <llarp/service/intro_set.hpp>

#include <set>

namespace llarp::dht
{
  struct PublishServiceJob : public TX<TXOwner, service::EncryptedIntroSet>
  {
    uint64_t relayOrder;
    service::EncryptedIntroSet introset{};

    PublishServiceJob(
        const TXOwner& asker,
        const service::EncryptedIntroSet& introset,
        AbstractContext* ctx,
        uint64_t relayOrder);

    bool
    Validate(const service::EncryptedIntroSet& introset) const override;

    void
    Start(const TXOwner& peer) override;

    runtime::Task<void>
    SendReply() override;
  };

  struct RelayedPublishServiceJob : public PublishServiceJob
  {
    PathID_t pathID;
    uint64_t txid;
    RelayedPublishServiceJob(
        const TXOwner& peer,
        const PathID_t& fromID,
        uint64_t txid,
        const service::EncryptedIntroSet& introset,
        AbstractContext* ctx,
        uint64_t relayOrder);

    runtime::Task<void>
    SendReply() override;
  };
}  // namespace llarp::dht

#endif
