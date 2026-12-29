#pragma once
#include <llarp/crypto/types.hpp>
#include <llarp/util/thread/queue.hpp>
#include <llarp/ev/ev.hpp>
#include <llarp/runtime/task.hpp>

#include <atomic>
#include <coroutine>
#include <memory>
#include <span>
#include <thread>

namespace llarp
{
  struct AbstractRouter;
}

namespace llarp::iwp
{
  static constexpr size_t worker_queue_size = 4096;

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

    void
    Enqueue(std::weak_ptr<Session> ptr, SharedSecret key, std::vector<Packet_t> pkts);

   private:
    struct WorkItem
    {
      std::weak_ptr<Session> session;
      SharedSecret key;
      std::vector<Packet_t> pkts;
    };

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
    DrainDeferredTXAsync(std::shared_ptr<Session> session, EventLoop_ptr loop);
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

    void
    Enqueue(std::weak_ptr<Session> ptr, std::vector<Packet_t> pkts);

   private:
    struct WorkItem
    {
      std::weak_ptr<Session> session;
      std::vector<Packet_t> pkts;
      uint64_t seq_base = 0;
    };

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

    void
    Encrypt(
        std::weak_ptr<Session> ptr, SharedSecret key, std::vector<EncryptWorker::Packet_t> pkts);

    void
    Decrypt(std::weak_ptr<Session> ptr, std::vector<DecryptWorker::Packet_t> pkts);
  };

}  // namespace llarp::iwp
