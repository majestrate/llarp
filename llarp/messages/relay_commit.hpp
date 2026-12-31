#pragma once

#include <llarp/crypto/encrypted_frame.hpp>
#include <llarp/crypto/types.hpp>
#include <llarp/messages/link_message_header.hpp>
#include <llarp/path/path_types.hpp>
#include <llarp/router_contact.hpp>
#include <llarp/runtime/task.hpp>

#include <array>
#include <memory>
#include <utility>

namespace llarp
{
  // forward declare
  struct AbstractRouter;
}  // namespace llarp

namespace llarp::path
{
  struct PathContext;
}  // namespace llarp::path

namespace llarp
{

  struct LR_CommitRecord
  {
    PubKey commkey;
    RouterID nextHop;
    TunnelNonce tunnelNonce;
    PathID_t txid, rxid;

    std::unique_ptr<RouterContact> nextRC;
    uint64_t version = 0;
    llarp_time_t lifetime = 0s;

    bool
    operator==(const LR_CommitRecord& other) const;
  };

  struct AbstractRouter;

  struct LR_CommitMessage : public LinkMessageHeader
  {
    std::array<EncryptedFrame, 8> frames;

    LR_CommitMessage(std::array<EncryptedFrame, 8> _frames);

    LR_CommitMessage() = default;
    LR_CommitMessage(const LR_CommitMessage&);
    LR_CommitMessage(LR_CommitMessage&&) noexcept;
    LR_CommitMessage&
    operator=(const LR_CommitMessage&);
    LR_CommitMessage&
    operator=(LR_CommitMessage&&) noexcept;

    void
    Clear();

    runtime::Task<bool>
    HandleMessage(AbstractRouter* router);

    runtime::Task<bool>
    AsyncDecrypt(llarp::path::PathContext* context) const;

    const char*
    Name() const;

    uint16_t
    Priority() const;
  };
}  // namespace llarp
