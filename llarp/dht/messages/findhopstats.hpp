#pragma once

#include <llarp/dht/message.hpp>
#include <llarp/router_id.hpp>

#include <optional>

namespace llarp::dht
{
  struct FindHopStatsMessage final : public IMessage
  {
    explicit FindHopStatsMessage(const Key_t& from);

    FindHopStatsMessage(
        uint64_t id,
        std::optional<RouterID> target = std::nullopt,
        std::optional<RouterID> peer = std::nullopt);

    runtime::Task<bool>
    HandleMessage(
        llarp_dht_context* ctx, std::vector<std::unique_ptr<IMessage>>& replies) const override;

    std::optional<RouterID> targetKey;
    std::optional<RouterID> peer;
    uint64_t txid = 0;
  };
}  // namespace llarp::dht
