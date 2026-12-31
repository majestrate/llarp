#pragma once

#include <llarp/dht/message_header.hpp>
#include <llarp/service/name.hpp>

namespace llarp::dht
{
  struct GotNameMessage final : public MessageHeader
  {
    explicit GotNameMessage(const Key_t& from, uint64_t txid, service::EncryptedName data);

    service::EncryptedName result;
    uint64_t TxID;
  };
}  // namespace llarp::dht
