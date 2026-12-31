#pragma once

#include <llarp/constants/evloop.hpp>
#include <llarp/util/time.hpp>
#include <llarp/runtime/task.hpp>

#include <coroutine>
#include <functional>
#include <memory>
#include <optional>
#include <span>
#include <string>
#include <vector>

namespace uvw
{
  class Loop;
}

namespace llarp
{
  struct SockAddr;
  struct UDPHandle;

  class TCPConnectionPool;
}  // namespace llarp

namespace llarp::runtime
{
  class Actor;
}  // namespace llarp::runtime

namespace llarp::vpn
{
  class NetworkInterface;
}  // namespace llarp::vpn

namespace llarp::net
{
  class Platform;

  struct IPPacket;
}  // namespace llarp::net

namespace llarp
{

  /// distinct event loop waker upper; used to idempotently schedule work on the next event loop
  ///
  /// Created via EventLoop::make_waker().
  class EventLoopWakeup
  {
   public:
    virtual ~EventLoopWakeup() = default;

    /// trigger this wakeup to fire on the next event loop iteration; does nothing if already
    /// triggered.
    virtual void
    Trigger() = 0;

    /// stop this wakeup and resume any suspended waiter with false.
    virtual void
    Stop() = 0;

    /// suspend until Trigger() fires on the event loop (returns true) or Stop() is called (returns
    /// false).
    virtual runtime::Task<bool>
    Wait() = 0;
  };

  /// holds a repeated timer on the event loop; the timer is removed on stop()/destruction
  class EventLoopRepeater
  {
   public:
    virtual ~EventLoopRepeater() = default;

    /// starts the repeater to fire every `every` period.
    virtual void
    start(llarp_time_t every) = 0;

    /// suspend until the next timer tick (returns true) or stop()/loop shutdown (returns false).
    virtual runtime::Task<bool>
    Wait() = 0;

    /// stops and closes the repeater, waking any suspended waiter with false.
    virtual void
    stop() = 0;
  };

  /// event loop IO cycle ticker; created via EventLoop::make_ticker().
  class EventLoopTicker
  {
   public:
    virtual ~EventLoopTicker() = default;

    /// suspend until the next event loop IO cycle tick (returns true) or stop()/shutdown (returns
    /// false).
    virtual runtime::Task<bool>
    Wait() = 0;

    /// stop the ticker and wake any suspended waiter with false.
    virtual void
    stop() = 0;
  };

  /// Abstract type to poll on a file descriptor on the event loop.
  class EventLoopPoller
  {
   public:
    virtual ~EventLoopPoller() = default;

    /// suspend until the file descriptor is readable (returns true) or closed/error (returns
    /// false).
    virtual runtime::Task<bool>
    Wait() = 0;

    /// stop polling on the event loop and wake any suspended waiter with false.
    virtual void
    close() = 0;
  };

  // this (nearly!) abstract base class
  // is overriden for each platform
  class EventLoop
  {
   public:
    // Runs the event loop. This does not return until sometime after `stop()` is called (and so
    // typically you want to run this in its own thread).
    virtual void
    run() = 0;

    virtual bool
    running() const = 0;

    // Returns a current steady clock time value representing the current time with event loop tick
    // granularity.  That is, the value is typically only updated at the beginning of an event loop
    // tick.
    virtual llarp_time_t
    time_now() const = 0;

    // Ensures execution continues on the event loop thread. If already invoked from within the
    // event loop thread this completes immediately without suspending; otherwise it suspends via
    // `schedule_soon()` to resume on the next event loop iteration.
    //
    // Best-effort hop: if the loop is stopping or its logic queue is full/disabled, execution may
    // resume inline on the caller's thread. Callers that mutate event-loop-owned state after
    // `co_await schedule()` MUST check `inEventLoop()` and abort cleanly if false.
    runtime::Task<void>
    schedule();

    // Suspends the calling coroutine and resumes it on the next event loop cycle; can be called
    // from any thread. Unlike `schedule()`, this always suspends even when called from the event
    // loop thread itself.
    //
    // Best-effort hop: if the loop is stopping or its logic queue is full/disabled, execution may
    // resume inline on the caller's thread. Callers that mutate event-loop-owned state after
    // `co_await schedule_soon()` MUST check `inEventLoop()` and abort cleanly if false.
    virtual runtime::Task<void>
    schedule_soon() = 0;

    // Suspends the calling coroutine for `delay_ms` and resumes it on the given actor.
    // Best-effort hop: if the event loop or `resume_on` stops before wake-up, returns early
    // without throwing `ActorNotRunning`. Callers touching actor-owned state after `sleep()`
    // MUST check `resume_on.on_actor()`.
    virtual runtime::Task<void>
    sleep(llarp_time_t delay_ms, runtime::Actor& resume_on) = 0;

    /// add a new event loop poller for `fd`
    virtual std::shared_ptr<EventLoopPoller>
    add_poller(int fd) = 0;

    /// attach a network interface and asynchronously yield inbound IP packets
    virtual runtime::AsyncGenerator<net::IPPacket>
    add_network_interface(std::shared_ptr<vpn::NetworkInterface> netif) = 0;

    /// create a ticker that wakes once per event loop IO cycle
    virtual std::shared_ptr<EventLoopTicker>
    make_ticker() = 0;

    virtual void
    stop() = 0;

    virtual ~EventLoop() = default;

    virtual const net::Platform*
    Net_ptr() const;

    // Constructs a UDP socket that can be used for sending and/or receiving via coroutines
    virtual std::shared_ptr<UDPHandle>
    make_udp() = 0;

    /// Make a thread-safe event loop waker (an "async" in libuv terminology) on this event loop;
    /// producers call `->Trigger()` and a consumer coroutine awaits `->Wait()`. (Multiple Trigger
    /// calls invoked before Wait resumes are coalesced into one wakeup).
    virtual std::shared_ptr<EventLoopWakeup>
    make_waker() = 0;

    // Initializes a new repeated timer object. Note that the timer is not actually started until
    // you call start() on the returned object.
    virtual std::shared_ptr<EventLoopRepeater>
    make_repeater() = 0;

    // Constructs and initializes a new default (libuv) event loop
    static std::shared_ptr<EventLoop>
    create(size_t num_threads, size_t queueLength = event_loop_queue_size);

    // Returns true if called from within the event loop thread, false otherwise.
    virtual bool
    inEventLoop() const = 0;

    // Returns the uvw::Loop *if* this event loop is backed by a uvw event loop (i.e. the default),
    // nullptr otherwise.  (This base class default always returns nullptr).
    virtual std::shared_ptr<uvw::Loop>
    MaybeGetUVWLoop();

    // Triggers an event loop wakeup; use when something has been done that requires the event loop
    // to wake up (e.g. adding to queues).  This is called implicitly by schedule() and
    // schedule_soon(). Idempotent and thread-safe.
    virtual void
    wakeup() = 0;

    /// Suspend and resume the calling coroutine on a worker thread.
    virtual runtime::Task<void>
    schedule_work() = 0;

    /// Suspend and resume the calling coroutine on the slow/disk I/O thread.
    virtual runtime::Task<void>
    schedule_slow_work() = 0;

    virtual size_t
    num_worker_threads() const = 0;

    virtual TCPConnectionPool&
    connection_pool() = 0;

    /// Take ownership of and launch a root Task<void> on this event loop.
    void
    spawn(runtime::Task<void> task);

    size_t
    active_tasks() const noexcept;

   private:
    std::shared_ptr<std::atomic<size_t>> m_ActiveTasks = std::make_shared<std::atomic<size_t>>(0);
  };

  using EventLoop_ptr = std::shared_ptr<EventLoop>;

}  // namespace llarp
