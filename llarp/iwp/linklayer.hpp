#pragma once

#include <llarp/crypto/encrypted.hpp>
#include <llarp/link/server.hpp>
#include <llarp/config/key_manager.hpp>
#include <llarp/ev/ev.hpp>

#include <llarp/iwp/hasher.hpp>
#include <llarp/iwp/session.hpp>
#include <llarp/util/rotating_bloom_filter.hpp>

#include <array>
#include <atomic>
#include <cstddef>
#include <memory>
#include <optional>
#include <span>
#include <unordered_set>

namespace llarp::iwp
{
  struct Session;

  struct LinkLayer final : public ILinkLayer
  {
    friend struct LinkLayerTestPeer;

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

    bool
    IsIntroReplayed(std::span<const byte_t> introBody, llarp_time_t now);

    bool
    RecordIntro(std::span<const byte_t> introBody, llarp_time_t now);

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

    std::pair<uint64_t, uint64_t>
    HashIntroBody(std::span<const byte_t> introBody) const noexcept;

    thread::Queue<std::weak_ptr<Session>> m_PlaintextReady{4096};
    std::unordered_set<std::shared_ptr<Session>, SessionAddrHash> m_CollectHash;

    std::atomic<bool> m_PlaintextScheduled{false};
    std::atomic<bool> m_PlaintextDirty{false};
    std::atomic<bool> m_PlaintextOverflow{false};
    std::atomic<bool> m_HashingScheduled{false};
    const bool m_Inbound;
    std::array<unsigned char, 16> m_IntroReplayKey{};
    util::RotatingBloomFilter m_IntroReplayFilter{60s, 4096, 7, 5500};

    std::shared_ptr<Session>
    SessionForAddr(const SockAddr& addr) const;
  };

  using LinkLayer_ptr = std::shared_ptr<LinkLayer>;
}  // namespace llarp::iwp
