#pragma once

#include <llarp/crypto/types.hpp>
#include <llarp/dht/message.hpp>
#include <llarp/routing/message_header.hpp>
#include <llarp/service/protocol_type.hpp>
#include <llarp/service/info.hpp>
#include <llarp/service/intro.hpp>
#include <llarp/service/handler.hpp>
#include <llarp/path/pathset.hpp>
#include <llarp/util/thread/ordered_completion_queue.hpp>

#include <deque>
#include <span>
#include <vector>

namespace llarp
{
  struct WireTypeHelpers;
}  // namespace llarp

namespace llarp::path
{
  /// forward declare
  struct Path;
}  // namespace llarp::path

namespace llarp::service
{
  struct Identity;
  struct Endpoint;

  /// inner message
  struct ProtocolMessage
  {
    ProtocolMessage(const ConvoTag& tag);
    ProtocolMessage();
    ProtocolMessage(const ProtocolMessage&);
    ProtocolMessage(ProtocolMessage&&) noexcept;
    ProtocolMessage&
    operator=(const ProtocolMessage&);
    ProtocolMessage&
    operator=(ProtocolMessage&&) noexcept;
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

    void
    PutBuffer(std::vector<byte_t>&& payload) noexcept;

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

  /// Dynamically sized hidden-service ciphertext payload bounded by MaxSize so moving
  /// ProtocolFrame across actor/worker queues is an O(1) vector move instead of copying
  /// an inline 2 KiB Encrypted<> buffer.
  struct ProtocolPayload
  {
    static constexpr size_t MaxSize = constants::service_proto_message_max_size;

    ProtocolPayload();
    ProtocolPayload(const byte_t* buf, size_t sz);
    ProtocolPayload(const ProtocolPayload&);
    ProtocolPayload(ProtocolPayload&&) noexcept;
    ProtocolPayload&
    operator=(const ProtocolPayload&);
    ProtocolPayload&
    operator=(ProtocolPayload&&) noexcept;
    ~ProtocolPayload();

    ProtocolPayload&
    operator=(std::span<const byte_t> buf);

    ProtocolPayload&
    operator=(std::vector<byte_t>&& buf);

    void
    Clear();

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
    operator==(const ProtocolPayload& other) const = default;

   private:
    friend struct llarp::WireTypeHelpers;
    std::vector<byte_t> _buf;
  };

  /// outer message
  struct ProtocolFrame final : public routing::MessageHeader
  {
    using Encrypted_t = ProtocolPayload;
    PQCipherBlock C{};
    Encrypted_t D{};
    uint64_t R;
    KeyExchangeNonce N{};
    Signature Z{};
    PathID_t F{};
    ConvoTag T{};

    size_t
    overhead() const noexcept;

    size_t
    total_size() const noexcept;

    ProtocolFrame();
    ProtocolFrame(const ProtocolFrame& other);
    ProtocolFrame(ProtocolFrame&& other) noexcept;

    ~ProtocolFrame();

    bool
    operator==(const ProtocolFrame& other) const;

    bool
    operator!=(const ProtocolFrame& other) const;

    ProtocolFrame&
    operator=(const ProtocolFrame& other);

    ProtocolFrame&
    operator=(ProtocolFrame&& other) noexcept;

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

    /// Decrypt D in-place when the caller owns this ProtocolFrame exclusively (avoids copying D).
    bool
    DecryptPayloadInPlaceInto(const SharedSecret& sharedkey, std::vector<ProtocolMessage>& into);

    void
    Clear();

    bool
    Verify(const ServiceInfo& from) const;

    runtime::Task<bool>
    HandleMessage(routing::IMessageHandler* h, AbstractRouter* r);
  };

}  // namespace llarp::service
