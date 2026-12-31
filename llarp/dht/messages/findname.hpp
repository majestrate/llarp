#pragma once

#include <llarp/dht/message_header.hpp>

namespace llarp::dht
{
  struct FindNameMessage final : public MessageHeader
  {
    explicit FindNameMessage(const Key_t& from, Key_t namehash, uint64_t txid);

    Key_t NameHash;
    uint64_t TxID;
  };
}  // namespace llarp::dht
