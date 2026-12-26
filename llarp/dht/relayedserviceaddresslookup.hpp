#pragma once
#include <llarp/dht/serviceaddresslookup.hpp>

#include <llarp/path/path_types.hpp>

namespace llarp::dht
{
  struct RelayedServiceAddressLookup : public ServiceAddressLookup
  {
    PathID_t pathID{};

    RelayedServiceAddressLookup(
        const PathID_t& pathid,
        uint64_t txid,
        uint64_t relayOrder,
        const Key_t& addr,
        AbstractContext* ctx,
        [[maybe_unused]] const Key_t& askpeer);

    runtime::Task<void>
    SendReply() override;
  };

}  // namespace llarp::dht
