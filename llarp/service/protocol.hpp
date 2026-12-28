#pragma once

#include <llarp/crypto/encrypted.hpp>
#include <llarp/crypto/types.hpp>
#include <llarp/dht/message.hpp>
#include <llarp/routing/message.hpp>
#include <llarp/service/protocol_type.hpp>
#include <llarp/service/identity.hpp>
#include <llarp/service/info.hpp>
#include <llarp/service/intro.hpp>
#include <llarp/service/handler.hpp>
#include <llarp/path/pathset.hpp>
#include <llarp/util/thread/ordered_completion_queue.hpp>

#include <deque>
#include <span>
#include <vector>

namespace llarp::path
{
  /// forward declare
  struct Path;
}  // namespace llarp::path

namespace llarp::service
{
  struct Endpoint;

  /// inner message
  struct ProtocolMessage
  {
    ProtocolMessage(const ConvoTag& tag);
    ProtocolMessage();
    ~ProtocolMessage();
    ProtocolType proto = ProtocolType::TrafficV4;
    llarp_time_t queued = 0s;
    std::vector<byte_t> payload;
    Introduction introReply{};
    ServiceInfo sender{};
    Endpoint* handler = nullptr;
    ConvoTag tag{};
    uint64_t seqno = 0;
    uint64_t version = llarp::constants::proto_version;
    /// Local-only inbound TunnelNonce ECN/flags byte propagated from the outer relay v1 frame.
    byte_t tunnel_flags = 0;

    /// encode metainfo for lmq endpoint auth
    std::vector<char>
    EncodeAuthInfo() const;

    void
    PutBuffer(std::span<const byte_t> payload);

    static void
    ProcessAsync(path::Path_ptr p, PathID_t from, std::shared_ptr<ProtocolMessage> self);

    /// True when every message claims `sender` as its origin.
    static bool
    MessagesFromSender(std::span<const ProtocolMessage> msgs, const ServiceInfo& sender);

    bool
    operator>(const ProtocolMessage& other) const
    {
      return seqno > other.seqno;
    }
  };

  /// outer message
  struct ProtocolFrame final : routing::IMessage
  {
    using Encrypted_t = Encrypted<constants::service_proto_message_max_size>;
    PQCipherBlock C{};
    Encrypted_t D{};
    uint64_t R;
    KeyExchangeNonce N{};
    Signature Z{};
    PathID_t F{};
    ConvoTag T{};

    size_t
    overhead() const noexcept override;

    size_t
    total_size() const noexcept override;

    ProtocolFrame(const ProtocolFrame& other)
        : IMessage{other}
        , C(other.C)
        , D(other.D)
        , R(other.R)
        , N(other.N)
        , Z(other.Z)
        , F(other.F)
        , T(other.T)
    {
      S = other.S;
      version = other.version;
    }

    ProtocolFrame() : IMessage{}
    {
      Clear();
    }

    ~ProtocolFrame() override;

    bool
    operator==(const ProtocolFrame& other) const;

    bool
    operator!=(const ProtocolFrame& other) const
    {
      return !(*this == other);
    }

    ProtocolFrame&
    operator=(const ProtocolFrame& other);

    bool
    EncryptAndSign(
        const ProtocolMessage& msg, const SharedSecret& sharedkey, const Identity& localIdent);

    bool
    EncryptAndSign(
        std::deque<ProtocolMessage>& msgs,
        const SharedSecret& sharedkey,
        const Identity& localIdent);

    bool
    Sign(const Identity& localIdent);

    runtime::Task<std::optional<std::vector<std::shared_ptr<ProtocolMessage>>>>
    AsyncDecryptAndVerify(
        EventLoop_ptr loop,
        path::Path_ptr fromPath,
        const Identity& localIdent,
        Endpoint* handler,
        bool returnOnActor = true) const;

    /// Detached fast path for established-session frames already validated on the endpoint actor.
    static void
    SpawnFastDecrypt(
        const EventLoop_ptr& loop,
        path::Path_ptr recvPath,
        ProtocolFrame frame,
        SharedSecret shared,
        ServiceInfo si,
        Endpoint* handler,
        thread::KeyedTicket ticket);

    bool
    DecryptPayloadInto(const SharedSecret& sharedkey, std::vector<ProtocolMessage>& into) const;

    void
    Clear() override
    {
      Zero(C);
      D.Clear();
      F.Zero();
      T.Zero();
      N.Zero();
      Z.Zero();
      R = 0;
      version = constants::proto_version;
    }

    bool
    Verify(const ServiceInfo& from) const;

    runtime::Task<bool>
    HandleMessage(routing::IMessageHandler* h, AbstractRouter* r) const override;
  };

}  // namespace llarp::service

namespace llarp
{
  template <>
  constexpr inline bool is_aligned_buffer<service::ProtocolFrame::Encrypted_t> = true;
}  // namespace llarp
