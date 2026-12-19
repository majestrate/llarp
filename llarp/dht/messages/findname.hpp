#pragma once

#include <llarp/dht/message.hpp>

namespace llarp::dht
{
  struct FindNameMessage : public IMessage
  {
    explicit FindNameMessage(const Key_t& from, Key_t namehash, uint64_t txid);

    bool
    BEncode(std::span<byte_t>& buf) const override;

    bool
    DecodeKey(std::span<const byte_t> key, std::span<const byte_t>& val) override;

    runtime::Task<bool>
    HandleMessage(struct llarp_dht_context* dht, std::vector<Ptr_t>& replies) const override;

    Key_t NameHash;
    uint64_t TxID;
  };

}  // namespace llarp::dht
