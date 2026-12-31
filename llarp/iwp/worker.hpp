#pragma once
#include <llarp/crypto/types.hpp>
#include <llarp/iwp/session.hpp>
#include <llarp/util/thread/ordered_completion_queue.hpp>
#include <llarp/ev/ev.hpp>
#include <llarp/runtime/task.hpp>

#include <atomic>
#include <coroutine>
#include <cstdint>
#include <memory>
#include <span>
#include <thread>
#include <variant>

namespace llarp
{
  struct AbstractRouter;
}

namespace llarp::thread
{
  template <typename Type>
  class Queue;
}  // namespace llarp::thread

namespace llarp::iwp
{
  static constexpr size_t worker_queue_size = 4096;

  struct LinkLayer;
  struct Session;
  struct SessionTestPeer;

  class EncryptWorker
  {
    friend struct SessionTestPeer;

   public:
    using Packet_t = std::vector<byte_t>;
    EncryptWorker() = default;
    ~EncryptWorker();

    void
    Start(size_t threads);

    void
    Stop();

    bool
    Running() const noexcept;

    void
    Enqueue(std::weak_ptr<Session> ptr, SharedSecret key, std::vector<Packet_t> pkts);

    bool
    EnqueueHash(
        std::weak_ptr<LinkLayer> link,
        std::weak_ptr<Session> ptr,
        uint64_t key,
        thread::KeyedTicket ticket,
        std::vector<HashRequest> requests);

    bool
    EnqueueEncrypt(
        std::weak_ptr<LinkLayer> link,
        std::weak_ptr<Session> ptr,
        uint64_t key,
        thread::KeyedTicket ticket,
        SharedSecret sessionKey,
        std::vector<Packet_t> pkts);

    /// Send already-encrypted packets directly via non-blocking sendmmsg when possible,
    /// falling back to the session's FIFO deferred async TX queue on EAGAIN/unavailable.
    static void
    SendEncryptedPackets(std::shared_ptr<Session> session, std::vector<Packet_t> pkts);

    static void
    ProcessHash(
        const std::weak_ptr<LinkLayer>& weak_link,
        std::weak_ptr<Session> weak_session,
        uint64_t key,
        thread::KeyedTicket ticket,
        const std::vector<HashRequest>& requests);

    static void
    ProcessEncrypt(
        const std::weak_ptr<LinkLayer>& weak_link,
        std::weak_ptr<Session> weak_session,
        uint64_t key,
        thread::KeyedTicket ticket,
        const SharedSecret& sessionKey,
        std::vector<Packet_t> pkts);

   private:
    struct PacketItem
    {
      std::weak_ptr<Session> session;
      SharedSecret key;
      std::vector<Packet_t> pkts;
    };

    struct HashItem
    {
      std::weak_ptr<LinkLayer> link;
      std::weak_ptr<Session> session;
      uint64_t key = 0;
      thread::KeyedTicket ticket{};
      std::vector<HashRequest> requests;
    };

    struct EncryptItem
    {
      std::weak_ptr<LinkLayer> link;
      std::weak_ptr<Session> session;
      uint64_t key = 0;
      thread::KeyedTicket ticket{};
      SharedSecret sessionKey{};
      std::vector<Packet_t> pkts;
    };

    using WorkItem = std::variant<PacketItem, HashItem, EncryptItem>;

    size_t
    SelectShard(const std::shared_ptr<Session>& session, size_t num_shards);

    void
    Work(size_t shard_idx);

    std::vector<std::unique_ptr<thread::Queue<WorkItem>>> m_Shards;
    std::atomic<size_t> m_NumShards{0};
    std::atomic<size_t> m_NextShard{0};
    std::vector<std::jthread> m_Threads;

    static void
    EncryptAndSendPackets(
        std::shared_ptr<Session> session, const SharedSecret& key, std::vector<Packet_t> pkts);

    static void
    EnqueueDeferredTX(
        std::shared_ptr<Session> session, const EventLoop_ptr& loop, std::vector<Packet_t> pkts);

    static runtime::Task<void>
    DrainDeferredTXAsync(
        std::shared_ptr<Session> session, std::weak_ptr<LinkLayer> linkWeak, EventLoop_ptr loop);
  };

  class DecryptWorker
  {
    friend struct SessionTestPeer;

   public:
    using Packet_t = std::vector<byte_t>;
    DecryptWorker() = default;
    ~DecryptWorker();

    void
    Start(size_t threads);

    void
    Stop();

    bool
    Running() const noexcept;

    void
    Enqueue(std::weak_ptr<Session> ptr, std::vector<Packet_t> pkts);

    bool
    EnqueueVerify(
        std::weak_ptr<LinkLayer> link,
        std::weak_ptr<Session> ptr,
        uint64_t key,
        thread::KeyedTicket ticket,
        std::vector<VerifyRequest> requests);

    bool
    EnqueueDecrypt(
        std::weak_ptr<LinkLayer> link,
        std::weak_ptr<Session> ptr,
        uint64_t key,
        thread::KeyedTicket ticket,
        SharedSecret sessionKey,
        std::vector<Packet_t> pkts,
        llarp_time_t now);

    static void
    ProcessVerify(
        const std::weak_ptr<LinkLayer>& weak_link,
        std::weak_ptr<Session> weak_session,
        uint64_t key,
        thread::KeyedTicket ticket,
        std::vector<VerifyRequest> requests);

    static void
    ProcessDecrypt(
        const std::weak_ptr<LinkLayer>& weak_link,
        std::weak_ptr<Session> weak_session,
        uint64_t key,
        thread::KeyedTicket ticket,
        const SharedSecret& sessionKey,
        std::vector<Packet_t> pkts,
        llarp_time_t now);

   private:
    struct PacketItem
    {
      std::weak_ptr<Session> session;
      std::vector<Packet_t> pkts;
      uint64_t seq_base = 0;
    };

    struct VerifyItem
    {
      std::weak_ptr<LinkLayer> link;
      std::weak_ptr<Session> session;
      uint64_t key = 0;
      thread::KeyedTicket ticket{};
      std::vector<VerifyRequest> requests;
    };

    struct DecryptItem
    {
      std::weak_ptr<LinkLayer> link;
      std::weak_ptr<Session> session;
      uint64_t key = 0;
      thread::KeyedTicket ticket{};
      SharedSecret sessionKey{};
      std::vector<Packet_t> pkts;
      llarp_time_t now = 0s;
    };

    using WorkItem = std::variant<PacketItem, VerifyItem, DecryptItem>;

    size_t
    SelectShard(const std::shared_ptr<Session>& session, size_t num_shards);

    void
    Work(size_t shard_idx);

    std::vector<std::unique_ptr<thread::Queue<WorkItem>>> m_Shards;
    std::atomic<size_t> m_NumShards{0};
    std::atomic<size_t> m_NextShard{0};
    std::vector<std::jthread> m_Threads;
    std::atomic<uint64_t> m_Seq{0};
  };

  class Worker
  {
    EncryptWorker m_Encrypt;
    DecryptWorker m_Decrypt;

   public:
    Worker() = default;
    ~Worker() = default;

    void
    Start(size_t threads);

    void
    Stop();

    bool
    Running() const noexcept;

    void
    Encrypt(
        std::weak_ptr<Session> ptr, SharedSecret key, std::vector<EncryptWorker::Packet_t> pkts);

    bool
    Hash(
        std::weak_ptr<LinkLayer> link,
        std::weak_ptr<Session> ptr,
        uint64_t key,
        thread::KeyedTicket ticket,
        std::vector<HashRequest> requests);

    bool
    Verify(
        std::weak_ptr<LinkLayer> link,
        std::weak_ptr<Session> ptr,
        uint64_t key,
        thread::KeyedTicket ticket,
        std::vector<VerifyRequest> requests);

    bool
    Encrypt(
        std::weak_ptr<LinkLayer> link,
        std::weak_ptr<Session> ptr,
        uint64_t key,
        thread::KeyedTicket ticket,
        SharedSecret sessionKey,
        std::vector<EncryptWorker::Packet_t> pkts);

    void
    Decrypt(std::weak_ptr<Session> ptr, std::vector<DecryptWorker::Packet_t> pkts);

    bool
    Decrypt(
        std::weak_ptr<LinkLayer> link,
        std::weak_ptr<Session> ptr,
        uint64_t key,
        thread::KeyedTicket ticket,
        SharedSecret sessionKey,
        std::vector<DecryptWorker::Packet_t> pkts,
        llarp_time_t now);
  };

}  // namespace llarp::iwp
