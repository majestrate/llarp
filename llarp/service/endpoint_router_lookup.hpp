#pragma once

#include <llarp/router_contact.hpp>
#include <llarp/router_id.hpp>
#include <llarp/service/endpoint_types.hpp>
#include <llarp/util/decaying_hashset.hpp>
#include <llarp/util/time.hpp>

#include <cstdint>
#include <vector>

namespace llarp::service
{
  /// Owns pending anonymous router lookups and the rate-limiting filter for
  /// checking whether inbound traffic senders are known in NodeDB.
  struct RouterLookupState
  {
    PendingRouters pendingRouters;
    util::DecayingHashSet<RouterID> knownRoutersFilter{60s};

    void
    Expire(llarp_time_t now);

    void
    CancelAll();

    bool
    ShouldCheckKnown(const RouterID& router);

    bool
    HasPending(const RouterID& router) const;

    void
    ResolveVerified(const RouterID& id, const std::vector<RouterContact>& foundRCs, bool valid);

    void
    ResolveEmptyByTxID(uint64_t txid);
  };

}  // namespace llarp::service
