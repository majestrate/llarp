#pragma once

#include <llarp/dht/message_header.hpp>
#include <llarp/service/intro_set.hpp>

#include <memory>
#include <optional>
#include <vector>

namespace llarp::dht
{
  /// acknowledgement to PublishIntroMessage or reply to FindIntroMessage
  struct GotIntroMessage final : public MessageHeader
  {
    /// the found introsets
    std::vector<service::EncryptedIntroSet> found;
    /// txid
    uint64_t txid = 0;
    /// the key of a router closer in keyspace if iterative lookup
    std::optional<Key_t> closer;
    bool relayed = false;

    explicit GotIntroMessage(const Key_t& from, bool relayed_ = false);

    GotIntroMessage(const GotIntroMessage& other);
    GotIntroMessage(GotIntroMessage&&) noexcept = default;
    GotIntroMessage&
    operator=(const GotIntroMessage&) = default;
    GotIntroMessage&
    operator=(GotIntroMessage&&) noexcept = default;

    /// for iterative reply
    GotIntroMessage(const Key_t& from, const Key_t& _closer, uint64_t _txid);

    /// for recursive reply
    GotIntroMessage(std::vector<service::EncryptedIntroSet> results, uint64_t txid);
  };

  using GotIntroMessage_constptr = std::shared_ptr<const GotIntroMessage>;
}  // namespace llarp::dht
