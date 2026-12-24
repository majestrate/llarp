#ifndef LLARP_DHT_EXPLORENETWORKJOB
#define LLARP_DHT_EXPLORENETWORKJOB

#include <llarp/dht/tx.hpp>
#include <llarp/router_id.hpp>

namespace llarp::dht
{
  struct ExploreNetworkJob : public TX<RouterID, RouterID>
  {
    ExploreNetworkJob(const RouterID& peer, AbstractContext* ctx);

    bool
    Validate(const RouterID&) const override;

    void
    Start(const TXOwner& peer) override;

    runtime::Task<void>
    SendReply() override;
  };
}  // namespace llarp::dht

#endif
