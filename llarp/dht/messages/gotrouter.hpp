#pragma once
#include <llarp/constants/proto.hpp>
#include <llarp/dht/message.hpp>
#include <llarp/router_contact.hpp>
#include <llarp/util/copy_or_nullptr.hpp>
#include <utility>
#include <vector>

namespace llarp::dht
{
  struct GotRouterMessage final : public IMessage
  {
    /// Explore replies advertise at most this many closer peers.
    static constexpr size_t MaxNearKeys = 4;

    GotRouterMessage(const Key_t& from, bool tunneled);
    GotRouterMessage(
        const Key_t& from, uint64_t id, const std::vector<RouterContact>& results, bool tunneled);

    GotRouterMessage(const Key_t& from, const Key_t& closer, uint64_t id, bool tunneled);

    GotRouterMessage(uint64_t id, std::vector<RouterID> _near, bool tunneled);

    /// gossip message
    GotRouterMessage(const RouterContact rc);

    GotRouterMessage(const GotRouterMessage& other);

    ~GotRouterMessage() override;

    runtime::Task<bool>
    HandleMessage(
        llarp_dht_context* ctx, std::vector<std::unique_ptr<IMessage>>& replies) const override;

    std::vector<RouterContact> foundRCs;
    std::vector<RouterID> nearKeys;
    std::unique_ptr<Key_t> closerTarget;
    uint64_t txid = 0;
    bool relayed = false;
  };

  using GotRouterMessage_constptr = std::shared_ptr<const GotRouterMessage>;
}  // namespace llarp::dht
