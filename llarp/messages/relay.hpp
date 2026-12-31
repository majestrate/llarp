#pragma once

#include <llarp/constants/link_layer.hpp>
#include <llarp/crypto/types.hpp>
#include <llarp/messages/link_message.hpp>
#include <llarp/path/path_types.hpp>

#include <cstdint>
#include <span>
#include <vector>

namespace llarp
{
  /// Local-only link queue priority assigned to pure TCP ACK / small return-control relay frames.
  /// Sits above bulk relay data (0) and strictly below path-control messages (LRCM=5, LRSM=6).
  static constexpr uint16_t RELAY_ACK_PRIORITY = 1;

  /// Legacy relay message version where only the 24-byte XChaCha20 nonce (Y[0..23]) is XORed per
  /// hop and trailing unused bytes (Y[24..31]) are normalized to 0.
  static constexpr uint64_t RELAY_VERSION_LEGACY = 0;

  /// Relay v1 message version where the 24-byte XChaCha20 nonce (Y[0..23]) is XORed per hop,
  /// trailing unused bytes (Y[24..30]) and reserved flag bits Y[31][6:0] are normalized to 0, and
  /// the MSB (bit 7) of Y[31] carries the in-band 1-bit ECN CE flag.
  /// Safe for XChaCha20 because libsodium only consumes the first 24 bytes (Y[0..23]).
  static constexpr uint64_t RELAY_VERSION_ECN = 1;

  /// First byte index in TunnelNonce outside the 24-byte XChaCha20 nonce (Y[24..31]).
  static constexpr size_t TUNNEL_NONCE_TRAILING_OFFSET = NONCESIZE;

  /// Index of the ECN/flags byte inside TunnelNonce (32-byte buffer, outside 24-byte XChaCha20
  /// nonce).
  static constexpr size_t TUNNEL_NONCE_FLAGS_INDEX = TUNNONCESIZE - 1;

  /// 1-bit ECN Congestion Experienced (CE) flag occupies the MSB (bit 7) of
  /// Y[TUNNEL_NONCE_FLAGS_INDEX].
  static constexpr byte_t TUNNEL_ECN_CE_MASK = 0x80U;

  /// Lower 7 bits [6:0] of Y[TUNNEL_NONCE_FLAGS_INDEX] are reserved and normalized to 0 so they
  /// cannot carry a cross-hop covert watermark.
  static constexpr byte_t TUNNEL_FLAGS_MASK = 0x7FU;

  /// Canonical v1 TunnelNonce flags byte values: unmarked (0x00) and CE marked (0x80).
  static constexpr byte_t TUNNEL_NONCE_UNMARKED = 0x00U;
  static constexpr byte_t TUNNEL_NONCE_CE = TUNNEL_ECN_CE_MASK;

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
        static_cast<unsigned>(flags) & static_cast<unsigned>(TUNNEL_ECN_CE_MASK));
  }

  /// Normalize trailing TunnelNonce bytes Y[24..31] outside the 24-byte XChaCha20 nonce to 0,
  /// preserving only the MSB ECN CE bit in Y[31] when `version == RELAY_VERSION_ECN`.
  constexpr void
  NormalizeTunnelNonce(TunnelNonce& nonce, uint64_t version) noexcept
  {
    for (size_t i = TUNNEL_NONCE_TRAILING_OFFSET; i < TUNNEL_NONCE_FLAGS_INDEX; ++i)
      nonce[i] = byte_t{0};
    nonce[TUNNEL_NONCE_FLAGS_INDEX] = IsTunnelECNVersion(version)
        ? CanonicalizeTunnelNonceFlags(nonce[TUNNEL_NONCE_FLAGS_INDEX])
        : byte_t{0};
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
    for (size_t i = TUNNEL_NONCE_TRAILING_OFFSET; i < TUNNEL_NONCE_FLAGS_INDEX; ++i)
      nonce[i] = byte_t{0};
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

  /// XOR the 24-byte XChaCha20 prefix of `nonce` with `mask`, and normalize trailing bytes
  /// Y[24..31] to 0 (preserving only the MSB CE bit in Y[31] when `version == RELAY_VERSION_ECN`).
  TunnelNonce
  XorTunnelNonce(const TunnelNonce& nonce, const TunnelNonce& mask, uint64_t version) noexcept;

  /// Canonicalize `nonce` for replay-filter insertion by zeroing all trailing bytes Y[24..31]
  /// unused by XChaCha20, so mutating ECN or trailing bytes cannot bypass replay detection.
  TunnelNonce
  ReplayFilterNonce(const TunnelNonce& nonce, uint64_t version) noexcept;

  /// Dynamically sized relay ciphertext payload bounded by MaxSize so moving
  /// RelayUpstreamMessage / RelayDownstreamMessage across worker and gather queues
  /// is an O(1) vector move instead of copying an inline 8 KiB Encrypted<> buffer.
  struct RelayPayload
  {
    static constexpr size_t MaxSize = MAX_LINK_MSG_SIZE - 128;

    RelayPayload() = default;
    RelayPayload(const RelayPayload&);
    RelayPayload(RelayPayload&&) noexcept;
    RelayPayload&
    operator=(const RelayPayload&);
    RelayPayload&
    operator=(RelayPayload&&) noexcept;
    ~RelayPayload();

    RelayPayload&
    operator=(std::span<const byte_t> buf);

    RelayPayload&
    operator=(std::vector<byte_t>&& buf) noexcept;

    std::vector<byte_t>
    TakeBuffer() noexcept;

    void
    Clear() noexcept;

    byte_t*
    data() noexcept;

    const byte_t*
    data() const noexcept;

    size_t
    size() const noexcept;

    bool
    empty() const noexcept;

    byte_t*
    begin() noexcept;

    byte_t*
    end() noexcept;

    const byte_t*
    begin() const noexcept;

    const byte_t*
    end() const noexcept;

    std::span<byte_t>
    Buffer() noexcept;

    bool
    operator==(const RelayPayload& other) const = default;

   private:
    std::vector<byte_t> _buf;
  };

  struct RelayUpstreamMessage : public ILinkMessage
  {
    RelayPayload X;
    TunnelNonce Y;
    /// Local scheduling priority (not serialized on the wire).
    uint16_t priority = 0;

    RelayUpstreamMessage();
    RelayUpstreamMessage(const RelayUpstreamMessage&);
    RelayUpstreamMessage(RelayUpstreamMessage&&) noexcept;
    RelayUpstreamMessage&
    operator=(const RelayUpstreamMessage&);
    RelayUpstreamMessage&
    operator=(RelayUpstreamMessage&&) noexcept;
    ~RelayUpstreamMessage() override;

    runtime::Task<bool>
    HandleMessage(AbstractRouter* router) override;

    void
    Clear() override;
    const char*
    Name() const override;
    uint16_t
    Priority() const override;

    byte_t
    Flags() const noexcept;
  };

  struct RelayDownstreamMessage : public ILinkMessage
  {
    RelayPayload X;
    TunnelNonce Y;

    RelayDownstreamMessage();
    RelayDownstreamMessage(const RelayDownstreamMessage&);
    RelayDownstreamMessage(RelayDownstreamMessage&&) noexcept;
    RelayDownstreamMessage&
    operator=(const RelayDownstreamMessage&);
    RelayDownstreamMessage&
    operator=(RelayDownstreamMessage&&) noexcept;
    ~RelayDownstreamMessage() override;

    runtime::Task<bool>
    HandleMessage(AbstractRouter* router) override;

    void
    Clear() override;

    const char*
    Name() const override;

    uint16_t
    Priority() const override;

    byte_t
    Flags() const noexcept;
  };

  void
  Randomize(RelayUpstreamMessage& msg);

  void
  Randomize(RelayDownstreamMessage& msg);
}  // namespace llarp
