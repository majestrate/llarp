#pragma once

#include <llarp/dht/key.hpp>
#include <llarp/router_id.hpp>
#include <llarp/service/address.hpp>
#include <llarp/util/time.hpp>

#include <cstdint>
#include <functional>
#include <memory>
#include <optional>
#include <string_view>

namespace llarp::service
{
  struct Endpoint;
  struct IntroSet;

  /// Coordinates rate-limited async IntroSet DHT refreshes for an OutboundContext.
  struct OutboundIntroLookup
  {
    using KeepAliveFn = std::function<std::shared_ptr<void>()>;
    using OnResultFn = std::function<void(
        const Address&, std::optional<IntroSet>, const RouterID&, llarp_time_t, uint64_t)>;

    static constexpr llarp_time_t UpdateInterval = 10s;

    bool updating = false;
    llarp_time_t lastUpdateAt = 0s;
    uint16_t fails = 0;

    void
    Update(
        Endpoint* endpoint,
        const dht::Key_t& location,
        const Address& addr,
        llarp_time_t now,
        bool markedBad,
        std::string_view ownerName,
        const KeepAliveFn& keepAlive,
        OnResultFn onResult);

    void
    OnComplete(bool found, uint64_t relayOrder, std::string_view ownerName);
  };

}  // namespace llarp::service
