#pragma once
#include <llarp/dht/key.hpp>
#include <llarp/dht/tx.hpp>
#include <llarp/service/address.hpp>
#include <llarp/service/intro_set.hpp>

namespace llarp::dht
{
  struct TXOwner;

  struct ServiceAddressLookup : public TX<TXOwner, service::EncryptedIntroSet>
  {
    Key_t location{};
    uint32_t relayOrder;

    ServiceAddressLookup(
        const TXOwner& asker, const Key_t& addr, AbstractContext* ctx, uint32_t relayOrder);

    bool
    Validate(const service::EncryptedIntroSet& value) const override;

    void
    Start(const TXOwner& peer) override;

    runtime::Task<void>
    SendReply() override;
  };
}  // namespace llarp::dht
