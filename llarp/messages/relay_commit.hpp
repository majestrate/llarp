#pragma once

#include <llarp/crypto/encrypted_frame.hpp>
#include <llarp/crypto/types.hpp>
#include <llarp/messages/link_message.hpp>
#include <llarp/path/path_types.hpp>

#include <array>
#include <memory>
#include <utility>

namespace llarp
{
  // forward declare
  struct AbstractRouter;
  namespace path
  {
    struct PathContext;
  }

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
    BDecode(std::span<const byte_t>& buf);

    bool
    BEncode(std::span<byte_t>& buf) const;

    bool
    operator==(const LR_CommitRecord& other) const;

   private:
    bool
    OnKey(std::span<const byte_t>& buffer, const std::span<const byte_t>* key);
  };

  struct LR_CommitMessage : public ILinkMessage
  {
    std::array<EncryptedFrame, 8> frames;

    LR_CommitMessage(std::array<EncryptedFrame, 8> _frames)
        : ILinkMessage(), frames(std::move(_frames))
    {}

    LR_CommitMessage() = default;

    ~LR_CommitMessage() override = default;

    void
    Clear() override;

    bool
    DecodeKey(std::span<const byte_t> key, std::span<const byte_t>& buf) override;

    bool
    BEncode(std::span<byte_t>& buf) const override;

    runtime::Task<bool>
    HandleMessage(AbstractRouter* router) const override;

    runtime::Task<bool>
    AsyncDecrypt(llarp::path::PathContext* context) const;

    const char*
    Name() const override
    {
      return "RelayCommit";
    }

    virtual uint16_t
    Priority() const override
    {
      return 5;
    }
  };
}  // namespace llarp
