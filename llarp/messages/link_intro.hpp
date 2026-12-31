#pragma once

#include <llarp/crypto/types.hpp>
#include <llarp/messages/link_message_header.hpp>
#include <llarp/router_contact.hpp>
#include <llarp/runtime/task.hpp>

namespace llarp
{
  struct AbstractRouter;
  struct ILinkEventHandler;
  struct ILinkSession;
}  // namespace llarp

namespace llarp::runtime
{
  class Actor;
}  // namespace llarp::runtime

namespace llarp
{

  struct LinkIntroMessage : public LinkMessageHeader
  {
    static constexpr size_t MaxSize = MAX_RC_SIZE + 256;

    LinkIntroMessage();
    LinkIntroMessage(const LinkIntroMessage&);
    LinkIntroMessage(LinkIntroMessage&&) noexcept;
    LinkIntroMessage&
    operator=(const LinkIntroMessage&);
    LinkIntroMessage&
    operator=(LinkIntroMessage&&) noexcept;
    ~LinkIntroMessage();

    RouterContact rc;
    KeyExchangeNonce N;
    Signature Z;
    uint64_t P;

    runtime::Task<bool>
    HandleMessage(AbstractRouter* router);

    runtime::Task<bool>
    Sign(ILinkEventHandler& events);

    runtime::Task<bool>
    Verify(runtime::Actor& worker) const;

    void
    Clear();

    const char*
    Name() const;

    // always first
    uint16_t
    Priority() const;
  };
}  // namespace llarp
