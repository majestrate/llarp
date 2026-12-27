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

  /// Legacy relay message version where all 32 bytes of TunnelNonce (Y) are XORed per hop.
  static constexpr uint64_t RELAY_VERSION_LEGACY = 0;

  /// Relay v1 message version where the last byte of TunnelNonce (Y[31]) is omitted from
  /// per-hop nonceXOR and used in-band for ECN and reserved relay flags.
  /// Safe for XChaCha20 because libsodium only consumes the first 24 bytes (Y[0..23]).
  static constexpr uint64_t RELAY_VERSION_ECN = 1;

  /// Index of the ECN/flags byte inside TunnelNonce (32-byte buffer, outside 24-byte XChaCha20
  /// nonce).
  static constexpr size_t TUNNEL_NONCE_FLAGS_INDEX = TUNNONCESIZE - 1;

  /// 1-bit ECN Congestion Experienced (CE) flag occupies the MSB (bit 7) of
  /// Y[TUNNEL_NONCE_FLAGS_INDEX].
  static constexpr byte_t TUNNEL_ECN_CE_MASK = 0x80U;

  /// Lower 7 bits [6:0] of Y[TUNNEL_NONCE_FLAGS_INDEX] are reserved and forced to 1 (0x7F) on v1
  /// relay messages so they cannot carry a cross-hop covert watermark.
  static constexpr byte_t TUNNEL_FLAGS_MASK = 0x7FU;

  /// Canonical v1 TunnelNonce flags byte values: unmarked (0x7F) and CE marked (0xFF).
  static constexpr byte_t TUNNEL_NONCE_UNMARKED = TUNNEL_FLAGS_MASK;
  static constexpr byte_t TUNNEL_NONCE_CE =
      static_cast<byte_t>(static_cast<unsigned>(TUNNEL_ECN_CE_MASK) | TUNNEL_FLAGS_MASK);

  constexpr bool
  IsTunnelECNVersion(uint64_t version) noexcept
  {
    return version == RELAY_VERSION_ECN;
  }

  constexpr byte_t
  GetTunnelNonceFlags(const TunnelNonce& nonce) noexcept
  {
    return nonce[TUNNEL_NONCE_FLAGS_INDEX];
  }

  constexpr byte_t
  CanonicalizeTunnelNonceFlags(byte_t flags) noexcept
  {
    return static_cast<byte_t>(
        static_cast<unsigned>(TUNNEL_FLAGS_MASK)
        | (static_cast<unsigned>(flags) & static_cast<unsigned>(TUNNEL_ECN_CE_MASK)));
  }

  /// Extract the canonicalized TunnelNonce flags byte for relay v1 messages, or 0 for legacy v0.
  constexpr byte_t
  ExtractTunnelNonceFlags(const TunnelNonce& nonce, uint64_t version) noexcept
  {
    return IsTunnelECNVersion(version) ? CanonicalizeTunnelNonceFlags(GetTunnelNonceFlags(nonce))
                                       : byte_t{0};
  }

  constexpr void
  SetTunnelNonceFlags(TunnelNonce& nonce, byte_t flags) noexcept
  {
    nonce[TUNNEL_NONCE_FLAGS_INDEX] = CanonicalizeTunnelNonceFlags(flags);
  }

  constexpr bool
  IsTunnelECNMarked(byte_t flags) noexcept
  {
    return (static_cast<unsigned>(flags) & static_cast<unsigned>(TUNNEL_ECN_CE_MASK)) != 0U;
  }

  constexpr bool
  IsTunnelECNMarked(const TunnelNonce& nonce) noexcept
  {
    return IsTunnelECNMarked(GetTunnelNonceFlags(nonce));
  }

  constexpr byte_t
  MarkTunnelECNCE() noexcept
  {
    return TUNNEL_NONCE_CE;
  }

  constexpr byte_t
  ClearTunnelECNCE() noexcept
  {
    return TUNNEL_NONCE_UNMARKED;
  }

  /// XOR `nonce` with `mask`. When `version == RELAY_VERSION_ECN`, omit the last byte
  /// (Y[TUNNEL_NONCE_FLAGS_INDEX]) from the XOR so the CE flag survives hop-by-hop while
  /// reserved bits [6:0] are forced set.
  TunnelNonce
  XorTunnelNonce(const TunnelNonce& nonce, const TunnelNonce& mask, uint64_t version) noexcept;

  /// Canonicalize `nonce` for replay-filter insertion. When `version == RELAY_VERSION_ECN`,
  /// zero the mutable ECN/flags byte so flipping Y[31] cannot bypass replay detection.
  TunnelNonce
  ReplayFilterNonce(const TunnelNonce& nonce, uint64_t version) noexcept;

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
