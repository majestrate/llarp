#pragma once

#include <llarp/crypto/types.hpp>
#include <llarp/dht/message.hpp>
#include <llarp/profiling.hpp>
#include <llarp/router_id.hpp>

#include <vector>

namespace llarp::dht
{
  struct GotHopStatsMessage final : public IMessage
  {
    explicit GotHopStatsMessage(const Key_t& from);

    GotHopStatsMessage(
        const Key_t& from, uint64_t id, RouterID answerer, std::vector<HopStatsRecord> records);

    /// Sign this reply with the answering router's identity key.
    bool
    Sign(const SecretKey& sk);

    /// Verify the reply signature against the claimed answerer identity.
    bool
    Verify() const;

    runtime::Task<bool>
    HandleMessage(
        llarp_dht_context* ctx, std::vector<std::unique_ptr<IMessage>>& replies) const override;

    RouterID answerer;
    std::vector<HopStatsRecord> records;
    uint64_t txid = 0;
    Signature Z;
  };
}  // namespace llarp::dht
