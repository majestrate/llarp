#pragma once

#include <llarp/crypto/types.hpp>
#include <llarp/util/types.hpp>
#include <llarp/crypto/encrypted_frame.hpp>
#include <llarp/util/decaying_hashset.hpp>
#include <llarp/messages/relay.hpp>
#include <vector>

#include <llarp/runtime/actor.hpp>
#include <llarp/runtime/task.hpp>

#include <atomic>
#include <memory>

namespace llarp
{
  struct AbstractRouter;
}

namespace llarp::routing
{
  struct IMessage;
}

namespace llarp::path
{
  struct IHopHandler
  {
    /// Byte offsets into an owned canonical bencoded RelayUpstream/RelayDownstream wire frame
    /// allowing intermediate transit hops to encrypt and rewrite pathid/nonce in-place without
    /// re-encoding.
    struct WireOffsets
    {
      uint32_t path_offset = 0;
      uint32_t payload_offset = 0;
      uint32_t payload_size = 0;
      uint32_t nonce_offset = 0;
      bool valid = false;
    };

    struct TrafficEvent_t
    {
      std::vector<byte_t> payload;
      TunnelNonce nonce;
      uint64_t version = RELAY_VERSION_LEGACY;
      WireOffsets wire{};
    };

    virtual ~IHopHandler() = default;

    virtual PathID_t
    RXID() const = 0;

    virtual void DecayFilters(llarp_time_t);

    virtual void DecayDownstreamFilter(llarp_time_t);

    virtual bool
    Expired(llarp_time_t now) const = 0;

    virtual bool
    ExpiresSoon(llarp_time_t now, llarp_time_t dlt) const = 0;

    /// send routing message and increment sequence number
    virtual runtime::Task<bool>
    SendRoutingMessage(const routing::IMessage& msg, AbstractRouter* r) = 0;

    /// send routing message carrying an initial TunnelNonce ECN/flags byte (used when relay v1)
    virtual runtime::Task<bool>
    SendRoutingMessageWithFlags(
        const routing::IMessage& msg, AbstractRouter* r, byte_t tunnel_flags) = 0;

    // handle data in upstream direction
    virtual runtime::Task<bool>
    HandleUpstream(std::vector<byte_t> X, TunnelNonce Y, AbstractRouter* r, uint64_t version) = 0;
    // handle data in downstream direction
    virtual runtime::Task<bool>
    HandleDownstream(std::vector<byte_t> X, TunnelNonce Y, AbstractRouter* r, uint64_t version) = 0;

    /// return timestamp last remote activity happened at
    virtual llarp_time_t
    LastRemoteActivityAt() const = 0;

    virtual runtime::Task<bool>
    HandleLRSM(uint64_t status, std::array<EncryptedFrame, 8>& frames, AbstractRouter* r) = 0;

    uint64_t
    NextSeqNo();

    // return the actor which owns this hop handler
    // used for scheduling tasks on the hop handler's thread.
    virtual runtime::Actor&
    owningActor() const noexcept = 0;

   protected:
    std::atomic<uint64_t> m_SequenceNum{0};

    virtual runtime::Task<void>
    HandleAllUpstream(std::vector<RelayUpstreamMessage> msgs, AbstractRouter* r) = 0;
    virtual runtime::Task<void>
    HandleAllDownstream(std::vector<RelayDownstreamMessage> msgs, AbstractRouter* r) = 0;
  };

  using HopHandler_ptr = std::shared_ptr<IHopHandler>;

}  // namespace llarp::path
