#pragma once
#include <llarp/net/sock_addr.hpp>
#include <llarp/crypto/types.hpp>
#include <llarp/ev/ev.hpp>
#include <llarp/runtime/task.hpp>
#include <llarp/iwp/message_buffer.hpp>
#include <llarp/util/thread/queue.hpp>
#include <coroutine>
#include <thread>
#include <vector>

namespace llarp::iwp
{

  struct Session;

  struct Hasher
  {
    struct VerifyResult
    {
      std::weak_ptr<Session> session;
      uint64_t msgid;
      bool result;

      bool
      operator>(const VerifyResult& other) const
      {
        return msgid > other.msgid;
      }
    };

   private:
    runtime::Task<void>
    schedule();

    std::vector<std::thread> m_Threads;
    thread::Queue<std::coroutine_handle<>> m_WorkQueue{1024};

   public:
    explicit Hasher(EventLoop_ptr ev);

    virtual ~Hasher();

    void
    start(size_t N_threads);

    void
    stop();

    bool
    is_running() const;

    virtual runtime::Task<bool>
    async_verify_hash(const InboundMessage& msg);

    virtual runtime::Task<std::vector<std::pair<uint64_t, bool>>>
    async_verify_many(std::vector<std::pair<uint64_t, InboundMessage>> msgs);

    virtual runtime::Task<std::vector<OutboundMessage>>
    async_hash_many(std::vector<OutboundMessage> msgs);
  };

}  // namespace llarp::iwp
