#pragma once
#include <llarp/dht/message.hpp>

namespace llarp::dht
{
  struct FindRouterMessage : public IMessage
  {
    // inbound parsing
    FindRouterMessage(const Key_t& from);

    // find by routerid
    FindRouterMessage(uint64_t id, const RouterID& target);

    // exploritory
    FindRouterMessage(uint64_t id);

    ~FindRouterMessage() override;

    runtime::Task<bool>
    HandleMessage(
        llarp_dht_context* ctx, std::vector<std::unique_ptr<IMessage>>& replies) const override;

    RouterID targetKey;
    bool iterative = false;
    bool exploritory = false;
    uint64_t txid = 0;
    uint64_t version = 0;
  };

  /// variant of FindRouterMessage relayed via path
  struct RelayedFindRouterMessage final : public FindRouterMessage
  {
    RelayedFindRouterMessage(const Key_t& from);

    /// handle a relayed FindRouterMessage, do a lookup on the dht and inform
    /// the path of the result
    /// TODO: smart path expiration logic needs to be implemented
    runtime::Task<bool>
    HandleMessage(llarp_dht_context* ctx, std::vector<IMessage::Ptr_t>& replies) const override;
  };
}  // namespace llarp::dht
