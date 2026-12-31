#pragma once

#include <llarp/service/address.hpp>
#include <llarp/service/endpoint_types.hpp>
#include <llarp/util/decaying_hashset.hpp>
#include <llarp/util/time.hpp>

#include <cstdint>
#include <memory>
#include <string_view>

namespace llarp::dht
{
  struct GotIntroMessage;
  struct GotNameMessage;
}  // namespace llarp::dht

namespace llarp::service
{
  /// Owns pending IntroSet/LNS DHT lookup jobs and the IntroSet lookup cooldown filter.
  struct IntroLookupState
  {
    PendingLookups pendingLookups;
    util::DecayingHashSet<Address> introsetLookupFilter{5s};

    uint64_t
    GenTXID() const;

    void
    PutLookup(IServiceLookup* lookup, uint64_t txid);

    void
    Expire(llarp_time_t now);

    void
    Decay(llarp_time_t now);

    void
    Clear();

    bool
    InsertFilter(const Address& addr);

    void
    RemoveFilter(const Address& addr);

    bool
    HandleGotIntro(
        const std::shared_ptr<const dht::GotIntroMessage>& msg,
        llarp_time_t now,
        std::string_view endpointName);

    bool
    HandleGotName(const std::shared_ptr<const dht::GotNameMessage>& msg);
  };

}  // namespace llarp::service
