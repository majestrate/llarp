#pragma once

#include <llarp/crypto/encrypted.hpp>
#include <llarp/link/server.hpp>
#include <llarp/config/key_manager.hpp>
#include <llarp/ev/ev.hpp>

#include <llarp/iwp/hasher.hpp>
#include <llarp/iwp/session.hpp>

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
      operator()(const std::shared_ptr<Session>& s) const
      {
        return hash(s);
      }
    };

   private:
    runtime::Task<void>
    RunWakeupLoop();

    runtime::Task<void>
    RunHashingLoop();

    runtime::Task<void>
    RunScheduledWakeup();

    runtime::Task<void>
    HandleWakeupPlaintext();

    runtime::Task<void>
    EnqueueHashing(std::shared_ptr<Session> s);

    runtime::Task<void>
    FlushHashing();

    const std::shared_ptr<EventLoopWakeup> m_Wakeup, m_HashingWakeup;
    std::atomic<bool> m_PlaintextScheduled{false};
    std::atomic<bool> m_PlaintextDirty{false};
    std::atomic<bool> m_HashingScheduled{false};
    std::unordered_set<std::shared_ptr<Session>, SessionAddrHash> m_CollectHash;

    const bool m_Inbound;

    std::shared_ptr<Session>
    SessionForAddr(const SockAddr& addr) const;
  };

  using LinkLayer_ptr = std::shared_ptr<LinkLayer>;
}  // namespace llarp::iwp
