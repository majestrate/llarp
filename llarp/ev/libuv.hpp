#pragma once
#ifdef WITH_LIBUV
#include <llarp/ev/ev.hpp>
#include <llarp/ev/udp_handle.hpp>
#include <llarp/util/thread/queue.hpp>

#include <coroutine>
#include <functional>
#include <map>
#include <vector>

extern "C"
{
  struct uv_loop_s;
  using uv_loop_t = struct uv_loop_s;
  struct uv_async_s;
  using uv_async_t = struct uv_async_s;
  struct uv_check_s;
  using uv_check_t = struct uv_check_s;
}

namespace llarp::uv
{
  struct CloseableUVHandle;

  template <typename UVHandle, typename Owner>
  struct HandleBox;

  class UVWakeup;
  class UVRepeater;
  class UVTicker;
  struct UDPHandle;

  class TCPConnectionPoolImpl;
  class TCPAcceptorImpl;

  class Loop : public llarp::EventLoop
  {
   public:
    template <typename UVHandle, typename Owner>
    friend struct HandleBox;
    friend UDPHandle;
    friend UVWakeup;
    friend UVRepeater;
    friend UVTicker;
    friend TCPConnectionPoolImpl;
    friend TCPAcceptorImpl;

    Loop(size_t queue_size, size_t worker_num_threads);
    ~Loop() override;

    void
    run() override;

    bool
    running() const override;

    llarp_time_t
    time_now() const override;

    runtime::Task<void>
    sleep(llarp_time_t delay_ms, runtime::Actor& resume_on) override;

    runtime::Task<void>
    sleep_on_loop(llarp_time_t delay_ms);

    void
    tick_event_loop();

    void
    stop() override;

    std::shared_ptr<EventLoopTicker>
    make_ticker() override;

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

    std::shared_ptr<EventLoopPoller>
    add_poller(int fd) override;

    void
    FlushLogic();

    ::uv_loop_t*
    raw() const noexcept;

    size_t
    tracked_handle_count() const noexcept;

    bool
    inEventLoop() const override;

    runtime::Task<void>
    schedule_work() override;

    runtime::Task<void>
    schedule_slow_work() override;

    size_t
    num_worker_threads() const override;

    void
    track_udp(std::weak_ptr<llarp::UDPHandle> udp);

    TCPConnectionPool&
    connection_pool() override;

    void
    mark_io_cycle() noexcept;

   protected:
    std::unique_ptr<::uv_loop_t> m_Impl;
    std::atomic<std::thread::id> m_EventLoopThreadID{};

    void
    io_cycle_complete();

   private:
    static void
    OnWakeUp(::uv_async_t* handle);

    static void
    OnCheck(::uv_check_t* handle);

    void
    retain_handle(std::shared_ptr<CloseableUVHandle> handle);

    std::shared_ptr<CloseableUVHandle>
    release_handle(CloseableUVHandle* handle) noexcept;

    void
    close_tracked_handles();

    void
    prune_expired_handles();

    void
    close_loop_handles();

    void
    shutdown_loop_impl();

    static constexpr uint32_t WakeupClosingBit = 1u << 31u;
    std::atomic<uint32_t> m_WakeupState{0};
    std::unique_ptr<::uv_async_t> m_WakeUp;
    std::unique_ptr<::uv_check_t> m_Check;
    std::vector<std::shared_ptr<CloseableUVHandle>> m_ActiveHandles;
    std::shared_ptr<TCPConnectionPool> m_ConnectionPool;
    std::vector<std::weak_ptr<llarp::UDPHandle>> m_UDPHandles;
    std::vector<std::weak_ptr<UVWakeup>> m_Wakers;
    std::vector<std::weak_ptr<UVRepeater>> m_Repeaters;
    using CoroQueue_t = llarp::thread::Queue<std::coroutine_handle<>>;

    CoroQueue_t m_LogicCalls;
    CoroQueue_t m_DiskCalls;
    CoroQueue_t m_WorkCalls;
    std::unique_ptr<std::thread> m_DiskThread;
    std::vector<std::thread> m_WorkThreads;
    std::vector<std::weak_ptr<EventLoopPoller>> m_Pollers;
    std::vector<std::weak_ptr<UVTicker>> m_tickers;

#ifdef LOKINET_DEBUG
    uint64_t last_time;
    uint64_t loop_run_count;
#endif
    std::atomic<uint32_t> m_nextID;
    bool m_IOCycleDirty{false};
    std::atomic<bool> m_Run;
    std::atomic<bool> m_StopRequested{false};

    void
    wakeup() override;
  };

}  // namespace llarp::uv
#endif
