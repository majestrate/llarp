#pragma once

#include <llarp/routing/dht_message.hpp>
#include <llarp/service/intro_set.hpp>
#include <llarp/service/lookup.hpp>

namespace llarp::service
{
  /// interval for which we will add to lookup timeout interval
  constexpr auto IntrosetLookupGraceInterval = 20s;

  struct HSLookupResult
  {
    Address remote;
    std::optional<IntroSet> introset;
    RouterID endpoint;
    llarp_time_t timeLeft;
    uint64_t relayOrder;
  };

  struct Endpoint;
  struct HiddenServiceAddressLookup : public IServiceLookup
  {
    const PubKey rootkey;
    uint64_t relayOrder;
    const dht::Key_t location;

    HiddenServiceAddressLookup(
        Endpoint* p,
        const dht::Key_t& location,
        const PubKey& rootkey,
        const RouterID& routerAsked,
        uint64_t relayOrder,
        uint64_t tx,
        llarp_time_t timeout);

    ~HiddenServiceAddressLookup() override = default;

    virtual bool
    IsFor(EndpointBase::AddressVariant_t addr) const override
    {
      if (const auto* ptr = std::get_if<Address>(&addr))
      {
        return Address{rootkey} == *ptr;
      }
      return false;
    }

    runtime::Task<std::optional<HSLookupResult>>
    Run(path::Path_ptr path, AbstractRouter* r);

    std::shared_ptr<routing::IMessage>
    BuildRequestMessage() override;
  };
}  // namespace llarp::service
