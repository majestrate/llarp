#pragma once
#ifdef WITH_IO_URING
#include <algorithm>
#include <coroutine>
#include <memory>
#include <llarp/ev/ev.hpp>
#include <llarp/util/atomic_shared_ptr.hpp>
#include <llarp/util/thread/queue.hpp>
#include <liburing.h>
namespace llarp::io_uring
{

  class Resource;
  class Ticker;

  class Loop : public llarp::EventLoop, public std::enable_shared_from_this<Loop>
  {
    ::io_uring m_Ring{};
    std::atomic<std::thread::id> m_EventLoopThreadID{};
    using CoroQueue_t = llarp::thread::Queue<std::coroutine_handle<>>;
    using CoroQueue_ptr = std::shared_ptr<CoroQueue_t>;
    CoroQueue_ptr m_LogicCalls;
    CoroQueue_ptr m_DiskCalls;
    CoroQueue_ptr m_WorkCalls;
    using Thread_ptr = std::shared_ptr<std::thread>;
    Thread_ptr m_DiskThread;
    std::vector<Thread_ptr> m_WorkerThreads;
    std::vector<std::shared_ptr<Resource>> m_Handles;
    std::vector<std::weak_ptr<Resource>> m_Timers;
    llarp_time_t m_Now;
    util::AtomicSharedPtr<EventLoopWakeup> m_LogicWaker;
    std::atomic<bool> m_LogicWakerReady{false};
    std::shared_ptr<EventLoopWakeup> m_TickerWaker;
    std::vector<std::weak_ptr<Ticker>> m_Tickers;
    std::shared_ptr<TCPConnectionPool> m_ConnectionPool;
    bool m_RingInitialized{false};
    std::atomic<bool> m_Run;

    void
    flush_logic();

    runtime::Task<void>
    run_logic_waker();

    runtime::Task<void>
    run_ticker_waker();

    runtime::Task<void>
    run_cleanup_handles();

   public:
    constexpr ::io_uring*
    ring()
    {
      return &m_Ring;
    };
    Loop(size_t queue_size, size_t worker_threads);
    ~Loop() override;

    template <typename Visit>
    void
    remove_handles_where(Visit v)
    {
      const auto removed = std::ranges::remove_if(m_Handles, v);
      m_Handles.erase(removed.begin(), removed.end());
    }

    void
    run() override;

    bool
    running() const override;

    llarp_time_t
    time_now() const override;

    runtime::Task<void>
    sleep(llarp_time_t delay_ms, runtime::Actor& resume_on) override;

    void
    stop() override;

    std::shared_ptr<EventLoopTicker>
    make_ticker() override;

    std::shared_ptr<EventLoopPoller>
    add_poller(int fd) override;

    runtime::AsyncGenerator<net::IPPacket>
    add_network_interface(std::shared_ptr<llarp::vpn::NetworkInterface> netif) override;

    runtime::Task<void>
    schedule_soon() override;

    std::shared_ptr<llarp::EventLoopWakeup>
    make_waker() override;

    std::shared_ptr<EventLoopRepeater>
    make_repeater() override;

    std::shared_ptr<llarp::UDPHandle>
    make_udp() override;

    std::shared_ptr<uvw::Loop>
    MaybeGetUVWLoop() override
    {
      return nullptr;
    }

    void
    wakeup() override;

    /// called before doing io on wakeup.
    void
    io_wakeup();

    bool
    inEventLoop() const override;

    runtime::Task<void>
    schedule_work() override;

    runtime::Task<void>
    schedule_slow_work() override;

    size_t
    num_worker_threads() const override;

    TCPConnectionPool&
    connection_pool() override;
  };

}  // namespace llarp::io_uring

#endif
