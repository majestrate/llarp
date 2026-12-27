#pragma once

#include <llarp/crypto/encrypted.hpp>
#include <llarp/crypto/types.hpp>
#include <llarp/messages/link_message.hpp>
#include <llarp/path/path_types.hpp>

#include <vector>

namespace llarp
{
  /// Local-only link queue priority assigned to pure TCP ACK / small return-control relay frames.
  /// Sits above bulk relay data (0) and strictly below path-control messages (LRCM=5, LRSM=6).
  static constexpr uint16_t RELAY_ACK_PRIORITY = 1;

  struct RelayUpstreamMessage : public ILinkMessage
  {
    Encrypted<MAX_LINK_MSG_SIZE - 128> X;
    TunnelNonce Y;
    /// Local scheduling priority (not serialized on the wire).
    uint16_t priority = 0;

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
