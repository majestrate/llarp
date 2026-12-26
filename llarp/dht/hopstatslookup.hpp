#pragma once
#include <llarp/dht/tx.hpp>

#include <llarp/path/path_types.hpp>
#include <llarp/profiling.hpp>
#include <llarp/router_id.hpp>

#include <memory>
#include <optional>

namespace llarp::path
{
  struct Path;
  using Path_ptr = std::shared_ptr<Path>;
}  // namespace llarp::path

namespace llarp::dht
{
  struct HopStatsLookup : public TX<RouterID, HopStatsRecord>
  {
    std::optional<RouterID> filter;

    HopStatsLookup(
        const TXOwner& whoasked,
        const RouterID& target,
        std::optional<RouterID> peer,
        AbstractContext* ctx);

    bool
    Validate(const HopStatsRecord& record) const override;

    void
    Start(const TXOwner& peer) override;

    runtime::Task<void>
    SendReply() override;
  };

  struct RemoteHopStatsLookup : public HopStatsLookup
  {
    path::Path_ptr path;

    RemoteHopStatsLookup(
        path::Path_ptr path,
        uint64_t txid,
        const RouterID& target,
        std::optional<RouterID> peer,
        AbstractContext* ctx);

    void
    Start(const TXOwner& peer) override;
  };
}  // namespace llarp::dht
