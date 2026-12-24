#pragma once

#include <llarp/crypto/types.hpp>
#include <llarp/exit/policy.hpp>
#include <llarp/routing/message.hpp>

#include <vector>

namespace llarp::routing
{
  struct ObtainExitMessage final : public IMessage
  {
    std::vector<exit::Policy> B;
    uint64_t E{0};
    PubKey I;
    uint64_t T{0};
    std::vector<exit::Policy> W;
    uint64_t X{0};
    Signature Z;

    ObtainExitMessage();

    ~ObtainExitMessage() override = default;

    void
    Clear() override;

    /// populates I and signs
    bool
    Sign(const SecretKey& sk);

    bool
    Verify() const;

    runtime::Task<bool>
    HandleMessage(IMessageHandler* h, AbstractRouter* r) const override;
  };

  struct GrantExitMessage final : IMessage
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
    HandleMessage(IMessageHandler* h, AbstractRouter* r) const override;

    void
    Clear() override;
  };

  struct RejectExitMessage final : IMessage
  {
    using Nonce_t = AlignedBuffer<16>;
    uint64_t B;
    std::vector<exit::Policy> R;
    uint64_t T;
    Nonce_t Y;
    Signature Z;

    void
    Clear() override;

    bool
    Sign(const llarp::SecretKey& sk);

    bool
    Verify(const llarp::PubKey& pk) const;

    runtime::Task<bool>
    HandleMessage(IMessageHandler* h, AbstractRouter* r) const override;
  };

  struct UpdateExitVerifyMessage final : IMessage
  {
    using Nonce_t = AlignedBuffer<16>;
    uint64_t T;
    Nonce_t Y;
    Signature Z;

    ~UpdateExitVerifyMessage() override = default;

    void
    Clear() override;

    runtime::Task<bool>
    HandleMessage(IMessageHandler* h, AbstractRouter* r) const override;
  };

  struct UpdateExitMessage final : IMessage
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
    HandleMessage(IMessageHandler* h, AbstractRouter* r) const override;

    void
    Clear() override;
  };

  struct CloseExitMessage final : IMessage
  {
    using Nonce_t = AlignedBuffer<16>;

    Nonce_t Y;
    Signature Z;

    runtime::Task<bool>
    HandleMessage(IMessageHandler* h, AbstractRouter* r) const override;

    bool
    Sign(const SecretKey& sk);

    bool
    Verify(const PubKey& pk) const;

    void
    Clear() override;
  };
}  // namespace llarp::routing
