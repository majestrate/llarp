#pragma once

#include <llarp/crypto/encrypted.hpp>
#include <llarp/link/server.hpp>
#include <llarp/config/key_manager.hpp>
#include <llarp/ev/ev.hpp>

#include <llarp/iwp/hasher.hpp>
#include <llarp/iwp/session.hpp>
#include <llarp/util/rotating_bloom_filter.hpp>
#include <llarp/util/thread/ordered_completion_queue.hpp>

#include <array>
#include <atomic>
#include <cstddef>
#include <cstdint>
#include <memory>
#include <optional>
#include <span>
#include <unordered_set>
#include <vector>

namespace llarp::iwp
{
  struct Session;

  struct LinkLayer final : public ILinkLayer, public std::enable_shared_from_this<LinkLayer>
  {
    friend struct LinkLayerTestPeer;
    friend class EncryptWorker;
    friend class DecryptWorker;

    /// Default per-IP inbound intro rate limit (intros/minute, 0 = unlimited).
    /// Runs before IsIntroReplayed() and Ed25519 verify in Session::HandleGotIntro(), so a single
    /// IP is capped at 30 SipHash-24 + counter checks/min total (blocking replay/bad-sig floods
    /// before SipHash-x24, Bloom lookups, or signature verify) at ~96 KiB fixed memory
    /// (4096 * 24 B IntroRateBucket). Legitimate peers (~1-2/min) and small NAT restarts (~10
    /// peers) fit comfortably; tradeoff: replays from a shared IP/NAT consume quota.
    /// Worst-case replay-filter contribution per IP stays <= 2.9% of one 1024-item bucket
    /// (~35 colliding IPs in the same bucket / ~560 distributed across 16 buckets to force an
    /// early rotation).
    static constexpr size_t DefaultMaxIntrosPerMinute = 30;

    LinkLayer(
        std::shared_ptr<KeyManager> keyManager,
        std::shared_ptr<EventLoop> ev,
        ILinkEventHandler& events,
        runtime::Actor& worker,
        bool permitInbound,
        size_t maxIntrosPerMinute = DefaultMaxIntrosPerMinute);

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

    uint64_t
    AllocateSessionKey() noexcept;

    void
    EraseSessionCrypto(uint64_t key);

    struct HashedMessageBatchEvent
    {
      std::weak_ptr<Session> session;
      std::vector<HashedMessage> msgs;
    };

    struct VerifiedMessageBatchEvent
    {
      std::weak_ptr<Session> session;
      std::vector<VerifiedMessage> msgs;
    };

    void
    SubmitHash(std::shared_ptr<Session> session, uint64_t key, std::vector<HashRequest> requests);

    void
    SubmitVerify(
        std::shared_ptr<Session> session, uint64_t key, std::vector<VerifyRequest> requests);

    void
    SubmitEncrypt(
        std::shared_ptr<Session> session,
        uint64_t key,
        SharedSecret sessionKey,
        std::vector<ILinkSession::Packet_t> pkts);

    void
    SubmitDecrypt(
        std::shared_ptr<Session> session,
        uint64_t key,
        SharedSecret sessionKey,
        std::vector<ILinkSession::Packet_t> pkts,
        llarp_time_t now);

    bool
    AllowIntro(const SockAddr& from, llarp_time_t now) noexcept;

    bool
    IsIntroReplayed(const SockAddr& from, std::span<const byte_t> introBody, llarp_time_t now);

    bool
    RecordIntro(const SockAddr& from, std::span<const byte_t> introBody, llarp_time_t now);

    struct SessionAddrHash
    {
      size_t
      hash(const std::shared_ptr<Session>& s) const;

      size_t
      operator()(const std::shared_ptr<Session>& s) const;
    };

   private:
    runtime::Task<void>
    RunScheduledWakeup(bool need_defer);

    runtime::Task<void>
    HandleWakeupPlaintext();

    runtime::Task<void>
    EnqueueHashing(std::shared_ptr<Session> s);

    runtime::Task<void>
    FlushHashing();

    void
    TriggerOrderedCryptoFlush();

    void
    FlushOrderedCrypto();

    runtime::Task<void>
    RetryOrderedCryptoAfter(llarp_time_t delay);

    struct EncryptedBatchEvent
    {
      std::weak_ptr<Session> session;
      std::vector<ILinkSession::Packet_t> pkts;
    };

    struct DecryptedBatchEvent
    {
      std::weak_ptr<Session> session;
      std::vector<Session::PlaintextEvent_t> events;
    };

    /// Multi-bucket intro replay filter parameters (~128 KiB fixed across 16 buckets:
    /// 16 * 2 * 512 * 8 B; m = 512 * 64 = 32,768 bits/gen, k = 7):
    ///   p_gen = (1 - exp(-k * n / m))^k,  p_2gen = 1 - (1 - p_gen)^2,  p_4gen = 1 - (1 - p_gen)^4
    ///   - 1 IP at DefaultMaxIntrosPerMinute (n = 30):  p_gen ~ 4.34e-16, p_2gen ~ 8.88e-16
    ///   - 10 IPs colliding in 1 bucket (n = 300):      p_gen ~ 3.55e-09, p_2gen ~ 7.10e-09
    ///   - 20 IPs colliding in 1 bucket (n = 600):      p_gen ~ 3.65e-07, p_2gen ~ 7.29e-07
    ///   - Full bucket cap (n = 1024):                  p_gen ~ 1.13e-05, p_2gen ~ 2.26e-05
    ///     (~1 in 44,200 normal; p_4gen ~ 4.52e-05, ~1 in 22,100 during salt-rotation grace when
    ///     prevIdx != curIdx).
    /// Total fixed intro-protection footprint per LinkLayer: ~224 KiB (96 KiB rate + 128 KiB
    /// replay).
    static constexpr llarp_time_t IntroReplayRotateInterval = 60s;
    static constexpr llarp_time_t IntroBucketSaltRotateInterval = 10min;
    static constexpr size_t IntroReplayBodySize =
        PubKey::SIZE + PubKey::SIZE + TUNNONCESIZE + Signature::SIZE;
    static constexpr size_t IntroReplayNumBuckets = 16;
    static constexpr size_t IntroReplayNumWords = 512;
    static constexpr size_t IntroReplayNumHashes = 7;
    static constexpr size_t IntroReplayMaxItems = 1024;

    void
    MaybeRotateIntroBucketSalt(llarp_time_t now) noexcept;

    uint64_t
    IntroBucketHash(
        const SockAddr& from, const AlignedBuffer<sizeof(uint64_t)>& salt) const noexcept;

    size_t
    IntroRateBucketIndex(const SockAddr& from) const noexcept;

    size_t
    IntroReplayBucketIndex(
        const SockAddr& from, const AlignedBuffer<sizeof(uint64_t)>& salt) const noexcept;

    size_t
    IntroReplayBucketIndex(const SockAddr& from) const noexcept;

    std::pair<uint64_t, uint64_t>
    HashIntro(const SockAddr& from, std::span<const byte_t> introBody) const noexcept;

    thread::Queue<std::weak_ptr<Session>> m_PlaintextReady{4096};
    std::unordered_set<std::shared_ptr<Session>, SessionAddrHash> m_CollectHash;

    struct CryptoPipeline
    {
      std::atomic<uint64_t> nextSessionKey{1};
      uint64_t nextPlaintextSeq{0};
      std::atomic<bool> flushScheduled{false};
      std::atomic<bool> dirty{false};
      bool retryArmed{false};
      thread::KeyedOrderedCompletionQueue<uint64_t, HashedMessageBatchEvent> hash;
      thread::KeyedOrderedCompletionQueue<uint64_t, VerifiedMessageBatchEvent> verify;
      thread::KeyedOrderedCompletionQueue<uint64_t, EncryptedBatchEvent> encrypt;
      thread::KeyedOrderedCompletionQueue<uint64_t, DecryptedBatchEvent> decrypt;
    };

    CryptoPipeline m_Crypto;

    std::atomic<bool> m_PlaintextScheduled{false};
    std::atomic<bool> m_PlaintextDirty{false};
    std::atomic<bool> m_PlaintextOverflow{false};
    std::atomic<bool> m_HashingScheduled{false};
    const bool m_Inbound;
    static constexpr llarp_time_t IntroRateWindow = 60s;
    static constexpr size_t IntroRateNumBuckets = 4096;

    struct IntroRateBucket
    {
      uint32_t current{0};
      uint32_t previous{0};
      std::optional<llarp_time_t> lastRotate;
    };

    struct IntroReplayState
    {
      AlignedBuffer<16> key{};
      AlignedBuffer<sizeof(uint64_t)> bucketSalt{};
      std::optional<AlignedBuffer<sizeof(uint64_t)>> prevBucketSalt;
      std::optional<llarp_time_t> bucketSaltLastRotate;
      std::array<IntroRateBucket, IntroRateNumBuckets> rateBuckets{};
      std::array<util::RotatingBloomFilter, IntroReplayNumBuckets> replayBuckets = []() {
        return []<size_t... Is>(std::index_sequence<Is...>) {
          return std::array<util::RotatingBloomFilter, IntroReplayNumBuckets>{
              ((void)Is,
               util::RotatingBloomFilter{
                   IntroReplayRotateInterval,
                   IntroReplayNumWords,
                   IntroReplayNumHashes,
                   IntroReplayMaxItems})...};
        }(std::make_index_sequence<IntroReplayNumBuckets>{});
      }();
    };

    IntroReplayState m_IntroReplay;
    const size_t m_MaxIntrosPerMinute;

    std::shared_ptr<Session>
    SessionForAddr(const SockAddr& addr) const;
  };

  using LinkLayer_ptr = std::shared_ptr<LinkLayer>;
}  // namespace llarp::iwp
