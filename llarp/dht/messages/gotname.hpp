#pragma once

#include <llarp/dht/message.hpp>
#include <llarp/service/name.hpp>

namespace llarp::dht
{
  struct GotNameMessage : public IMessage
  {
    explicit GotNameMessage(const Key_t& from, uint64_t txid, service::EncryptedName data);

    bool
    BEncode(std::span<byte_t>& buf) const override;

    bool
    DecodeKey(std::span<const byte_t> key, std::span<const byte_t>& val) override;

    runtime::Task<bool>
    HandleMessage(struct llarp_dht_context* dht, std::vector<Ptr_t>& replies) const override;

    service::EncryptedName result;
    uint64_t TxID;
  };

}  // namespace llarp::dht
