#pragma once

#include <llarp/crypto/encrypted.hpp>
#include <llarp/crypto/types.hpp>
#include <llarp/messages/link_message.hpp>
#include <llarp/path/path_types.hpp>

#include <vector>

namespace llarp
{
  struct RelayUpstreamMessage : public ILinkMessage
  {
    Encrypted<MAX_LINK_MSG_SIZE - 128> X;
    TunnelNonce Y;

    runtime::Task<bool>
    HandleMessage(AbstractRouter* router) const override;

    void
    Clear() override;
    const char*
    Name() const override;
    uint16_t
    Priority() const override;
  };

  struct RelayDownstreamMessage : public ILinkMessage
  {
    Encrypted<MAX_LINK_MSG_SIZE - 128> X;
    TunnelNonce Y;

    runtime::Task<bool>
    HandleMessage(AbstractRouter* router) const override;

    void
    Clear() override;

    const char*
    Name() const override;

    uint16_t
    Priority() const override;
  };
}  // namespace llarp
