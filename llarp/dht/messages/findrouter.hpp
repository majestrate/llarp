#pragma once
#include <llarp/dht/message_header.hpp>
#include <llarp/router_id.hpp>

namespace llarp::dht
{
  struct FindRouterMessage final : public MessageHeader
  {
    // inbound parsing
    explicit FindRouterMessage(const Key_t& from, bool relayed_ = false);

    // find by routerid
    FindRouterMessage(uint64_t id, const RouterID& target);

    // exploritory
    explicit FindRouterMessage(uint64_t id);

    RouterID targetKey;
    bool iterative = false;
    bool exploritory = false;
    bool relayed = false;
    uint64_t txid = 0;
    uint64_t version = 0;
  };
}  // namespace llarp::dht
