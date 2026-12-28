#pragma once

#include <llarp/constants/link_layer.hpp>
#include <llarp/crypto/encrypted.hpp>
#include <llarp/link/server.hpp>
#include <llarp/config/key_manager.hpp>
#include <llarp/ev/ev.hpp>

#include <llarp/iwp/hasher.hpp>
#include <llarp/iwp/session.hpp>
#include <llarp/util/decaying_hashset.hpp>

#include <array>
#include <atomic>
#include <memory>
#include <optional>
#include <unordered_set>

namespace llarp::iwp
{
  struct Session;

  struct LinkLayer final : public ILinkLayer
  {
    LinkLayer(
        std::shared_ptr<KeyManager> keyManager,
        std::shared_ptr<EventLoop> ev,
        ILinkEventHandler& events,
        runtime::Actor& worker,
        bool permitInbound);

    ~LinkLayer() override;

    std::shared_ptr<ILinkSession>
    NewOutboundSession(const RouterContact& rc, const AddressInfo& ai) override;

    std::string_view
    Name() const override;

    uint16_t
    Rank() const override;

    runtime::Task<void>
    RunRecvLoop() override;

    void
    WakeupPlaintext();

    void
    WakeupPlaintext(std::weak_ptr<Session> session);

    std::string
    PrintableName() const;

    Hasher*
    hasher();

    void
    TriggerHashing(std::shared_ptr<Session> s);

    struct SessionAddrHash
    {
      size_t
      hash(const std::shared_ptr<Session>& s) const;

      size_t
      operator()(const std::shared_ptr<Session>& s) const;
    };

   private:
    runtime::Task<void>
    RunScheduledWakeup();

    runtime::Task<void>
    HandleWakeupPlaintext();

    runtime::Task<void>
    EnqueueHashing(std::shared_ptr<Session> s);

    runtime::Task<void>
    FlushHashing();

    thread::Queue<std::weak_ptr<Session>> m_PlaintextReady{4096};
    std::unordered_set<std::shared_ptr<Session>, SessionAddrHash> m_CollectHash;

    std::atomic<bool> m_PlaintextScheduled{false};
    std::atomic<bool> m_PlaintextDirty{false};
    std::atomic<bool> m_HashingScheduled{false};
    const bool m_Inbound;

    std::shared_ptr<Session>
    SessionForAddr(const SockAddr& addr) const;

   public:
    /// Rate-limit new inbound intro attempts before expensive verify/DH.
    bool
    AllowInboundIntro(llarp_time_t now);

    /// Return false if this intro signature was already accepted recently.
    bool
    AcceptIntroSignature(const Signature& sig, llarp_time_t now);

    /// True if a pending inbound session already claimed this identity.
    bool
    HasPendingIdentity(const PubKey& ident, const SockAddr& except) const;

   private:
    struct IntroSigHash
    {
      size_t
      operator()(const std::array<byte_t, SIGSIZE>& sig) const noexcept
      {
        size_t h = 1469598103934665603ULL;
        for (auto b : sig)
        {
          h ^= b;
          h *= 1099511628211ULL;
        }
        return h;
      }
    };

    util::DecayingHashSet<std::array<byte_t, SIGSIZE>, IntroSigHash> m_SeenIntros{
        IntroReplayWindow};
    llarp_time_t m_IntroWindowStart{0s};
    size_t m_IntrosThisWindow{0};
  };

  using LinkLayer_ptr = std::shared_ptr<LinkLayer>;
}  // namespace llarp::iwp
