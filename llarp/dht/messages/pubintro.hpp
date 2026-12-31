#pragma once
#include <llarp/dht/message_header.hpp>
#include <llarp/service/intro_set.hpp>

#include <utility>
#include <vector>

namespace llarp::dht
{
  struct PublishIntroMessage final : public MessageHeader
  {
    static const uint64_t MaxPropagationDepth;
    llarp::service::EncryptedIntroSet introset;
    bool relayed = false;
    uint64_t relayOrder = 0;
    uint64_t txID = 0;

    PublishIntroMessage(const Key_t& from, bool relayed_);

    PublishIntroMessage(
        const llarp::service::EncryptedIntroSet& introset_,
        uint64_t tx,
        bool relayed_,
        uint64_t relayOrder_);
  };
}  // namespace llarp::dht
