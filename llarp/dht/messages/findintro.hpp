#pragma once

#include <llarp/dht/message_header.hpp>
#include <llarp/service/address.hpp>
#include <llarp/service/tag.hpp>

namespace llarp::dht
{
  struct FindIntroMessage final : public MessageHeader
  {
    Key_t location;
    llarp::service::Tag tagName;
    uint64_t txID = 0;
    bool relayed = false;
    uint64_t relayOrder = 0;

    FindIntroMessage(const Key_t& from, bool relay, uint64_t order);

    FindIntroMessage(const llarp::service::Tag& tag, uint64_t txid);

    explicit FindIntroMessage(uint64_t txid, const Key_t& addr, uint64_t order);
  };
}  // namespace llarp::dht
