#pragma once

#include <llarp/crypto/encrypted.hpp>
#include <llarp/link/server.hpp>
#include <llarp/config/key_manager.hpp>
#include <llarp/ev/ev.hpp>

#include "hasher.hpp"
#include "session.hpp"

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

    runtime::FireAndForget
    RunRecvLoop() override;

    runtime::FireAndForget
    WakeupPlaintext();

    std::string
    PrintableName() const;

    Hasher*
    hasher();

    runtime::FireAndForget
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
    runtime::FireAndForget
    RunWakeupLoop();

    runtime::FireAndForget
    RunHashingLoop();

    runtime::FireAndForget
    HandleWakeupPlaintext();

    runtime::FireAndForget
    FlushHashing();

    const std::shared_ptr<EventLoopWakeup> m_Wakeup, m_HashingWakeup;
    std::atomic<bool> m_PlaintextScheduled{false};
    std::atomic<bool> m_HashingScheduled{false};
    std::vector<ILinkSession*> m_WakingUp;
    std::unordered_set<std::shared_ptr<Session>, SessionAddrHash> m_CollectHash;

    const bool m_Inbound;

    std::shared_ptr<Session>
    SessionForAddr(const SockAddr& addr) const;
  };

  using LinkLayer_ptr = std::shared_ptr<LinkLayer>;
}  // namespace llarp::iwp
