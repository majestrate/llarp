#pragma once

#include <llarp/dht/message.hpp>
#include <llarp/routing/message.hpp>
#include <llarp/service/address.hpp>
#include <llarp/service/tag.hpp>

namespace llarp::dht
{
  struct FindIntroMessage final : public IMessage
  {
    Key_t location;
    llarp::service::Tag tagName;
    uint64_t txID = 0;
    bool relayed = false;
    uint64_t relayOrder = 0;

    FindIntroMessage(const Key_t& from, bool relay, uint64_t order);

    FindIntroMessage(const llarp::service::Tag& tag, uint64_t txid);

    explicit FindIntroMessage(uint64_t txid, const Key_t& addr, uint64_t order);

    ~FindIntroMessage() override;

    runtime::Task<bool>
    HandleMessage(llarp_dht_context* ctx, std::vector<IMessage::Ptr_t>& replies) const override;
  };
}  // namespace llarp::dht
