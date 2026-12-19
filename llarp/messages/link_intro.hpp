#pragma once

#include <llarp/crypto/types.hpp>
#include "link_message.hpp"
#include <llarp/router_contact.hpp>
#include <llarp/runtime/task.hpp>

namespace llarp
{
  struct ILinkEventHandler;
  struct ILinkSession;

  namespace runtime
  {
    class Actor;
  }

  struct LinkIntroMessage : public ILinkMessage
  {
    static constexpr size_t MaxSize = MAX_RC_SIZE + 256;

    LinkIntroMessage() : ILinkMessage()
    {}

    RouterContact rc;
    KeyExchangeNonce N;
    Signature Z;
    uint64_t P;

    bool
    DecodeKey(std::span<const byte_t> key, std::span<const byte_t>& buf) override;

    bool
    BEncode(std::span<byte_t>& buf) const override;

    runtime::Task<bool>
    HandleMessage(AbstractRouter* router) const override;

    runtime::Task<bool>
    Sign(ILinkEventHandler& events);

    runtime::Task<bool>
    Verify(runtime::Actor& worker) const;

    void
    Clear() override;

    const char*
    Name() const override
    {
      return "LinkIntro";
    }

    // always first
    uint16_t
    Priority() const override
    {
      return std::numeric_limits<uint16_t>::max();
    }
  };
}  // namespace llarp
