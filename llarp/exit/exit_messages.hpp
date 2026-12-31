#pragma once

#include <llarp/crypto/types.hpp>
#include <llarp/exit/policy.hpp>
#include <llarp/routing/message_header.hpp>

#include <vector>

namespace llarp::routing
{
  struct ObtainExitMessage final : public MessageHeader
  {
    std::vector<exit::Policy> B;
    uint64_t E{0};
    PubKey I;
    uint64_t T{0};
    std::vector<exit::Policy> W;
    uint64_t X{0};
    Signature Z;

    ObtainExitMessage() = default;

    void
    Clear();

    /// populates I and signs
    bool
    Sign(const SecretKey& sk);

    bool
    Verify() const;

    runtime::Task<bool>
    HandleMessage(IMessageHandler* h, AbstractRouter* r);
  };

  struct GrantExitMessage final : public MessageHeader
  {
    using Nonce_t = AlignedBuffer<16>;

    uint64_t T;
    Nonce_t Y;
    Signature Z;

    bool
    Sign(const SecretKey& sk);

    bool
    Verify(const PubKey& pk) const;

    runtime::Task<bool>
    HandleMessage(IMessageHandler* h, AbstractRouter* r);

    void
    Clear();
  };

  struct RejectExitMessage final : public MessageHeader
  {
    using Nonce_t = AlignedBuffer<16>;
    uint64_t B;
    std::vector<exit::Policy> R;
    uint64_t T;
    Nonce_t Y;
    Signature Z;

    void
    Clear();

    bool
    Sign(const llarp::SecretKey& sk);

    bool
    Verify(const llarp::PubKey& pk) const;

    runtime::Task<bool>
    HandleMessage(IMessageHandler* h, AbstractRouter* r);
  };

  struct UpdateExitVerifyMessage final : public MessageHeader
  {
    using Nonce_t = AlignedBuffer<16>;
    uint64_t T;
    Nonce_t Y;
    Signature Z;

    void
    Clear();

    runtime::Task<bool>
    HandleMessage(IMessageHandler* h, AbstractRouter* r);
  };

  struct UpdateExitMessage final : public MessageHeader
  {
    using Nonce_t = AlignedBuffer<16>;
    PathID_t P;
    uint64_t T;
    Nonce_t Y;
    Signature Z;

    bool
    Sign(const SecretKey& sk);

    bool
    Verify(const PubKey& pk) const;

    runtime::Task<bool>
    HandleMessage(IMessageHandler* h, AbstractRouter* r);

    void
    Clear();
  };

  struct CloseExitMessage final : public MessageHeader
  {
    using Nonce_t = AlignedBuffer<16>;

    Nonce_t Y;
    Signature Z;

    runtime::Task<bool>
    HandleMessage(IMessageHandler* h, AbstractRouter* r);

    bool
    Sign(const SecretKey& sk);

    bool
    Verify(const PubKey& pk) const;

    void
    Clear();
  };
}  // namespace llarp::routing
