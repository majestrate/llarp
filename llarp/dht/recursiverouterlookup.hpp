#pragma once
#include <llarp/dht/tx.hpp>

#include <llarp/router_contact.hpp>
#include <llarp/router_id.hpp>

namespace llarp::dht
{
  struct RecursiveRouterLookup : public TX<RouterID, RouterContact>
  {
    RecursiveRouterLookup(const TXOwner& whoasked, const RouterID& target, AbstractContext* ctx);

    bool
    Validate(const RouterContact& rc) const override;

    void
    Start(const TXOwner& peer) override;

    runtime::Task<void>
    SendReply() override;
  };
}  // namespace llarp::dht
