#include <catch2/catch.hpp>

#include <actor_test_util.hpp>
#include <deque>

#include <llarp.hpp>
#include <llarp/ev/ev.hpp>
#include <llarp/ev/tcp_handle.hpp>
#include <llarp/ev/udp_handle.hpp>
#include <llarp/net/ip_packet.hpp>
#include <llarp/net/sock_addr.hpp>
#include <llarp/runtime/actor.hpp>
#include <llarp/util/buffer.hpp>

#ifdef WITH_LIBUV
#include <llarp/ev/libuv.hpp>
#include <uv.h>
#endif

#ifdef WITH_IO_URING
#include <llarp/ev/io_uring.hpp>
#endif

#include <unistd.h>

#include <algorithm>
#include <array>
#include <atomic>
#include <cerrno>
#include <chrono>
#include <cstring>
#include <functional>
#include <future>
#include <limits>
#include <memory>
#include <stdexcept>
#include <string_view>
#include <system_error>
#include <thread>
#include <tuple>
#include <vector>

namespace
{
  using namespace std::chrono_literals;

  template <typename T>
  T
  run_on_loop(const llarp::EventLoop_ptr& loop, llarp::runtime::Task<T> task)
  {
    std::promise<T> done;
    auto ftr = done.get_future();
    loop->spawn(
        [](llarp::EventLoop_ptr ev,
           std::promise<T>& p,
           llarp::runtime::Task<T> work) -> llarp::runtime::Task<void> {
          try
          {
            co_await ev->schedule();
            if constexpr (std::is_void_v<T>)
            {
              co_await std::move(work);
              p.set_value();
            }
            else
            {
              p.set_value(co_await std::move(work));
            }
          }
          catch (...)
          {
            p.set_exception(std::current_exception());
          }
        }(loop, done, std::move(task)));
    return ftr.get();
  }

  struct LoopRunner
  {
    llarp::EventLoop_ptr loop;
    std::thread thread;

    explicit LoopRunner(llarp::EventLoop_ptr l) : loop{std::move(l)}
    {
      thread = std::thread([this]() { loop->run(); });
      // Wait for an actual event loop tick so m_EventLoopThreadID is published.
      std::promise<void> started;
      auto ftr = started.get_future();
      loop->spawn([](llarp::EventLoop_ptr ev, std::promise<void>& p) -> llarp::runtime::Task<void> {
        co_await ev->schedule_soon();
        p.set_value();
      }(loop, started));
      ftr.wait();
    }

    ~LoopRunner()
    {
      stop();
    }

    void
    stop()
    {
      if (loop)
        loop->stop();
      if (thread.joinable())
        thread.join();
    }
  };

  class CloseAsyncTestLoop final : public llarp::EventLoop
  {
   public:
    std::function<void()> on_wakeup;
    std::atomic<bool> stop_called{false};

    void
    run() override
    {}
    bool
    running() const override
    {
      return not stop_called.load(std::memory_order_acquire);
    }
    llarp_time_t
    time_now() const override
    {
      return llarp::time_now_ms();
    }
    llarp::runtime::Task<void>
    schedule_soon() override
    {
      co_return;
    }
    llarp::runtime::Task<void>
    sleep(llarp_time_t, llarp::runtime::Actor& resume_on) override
    {
      if (not resume_on.running())
        co_return;
      try
      {
        co_await resume_on.invoke([] {});
      }
      catch (const llarp::runtime::ActorNotRunning&)
      {
        co_return;
      }
    }
    std::shared_ptr<llarp::EventLoopPoller>
    add_poller(int) override
    {
      return nullptr;
    }
    llarp::runtime::AsyncGenerator<llarp::net::IPPacket>
    add_network_interface(std::shared_ptr<llarp::vpn::NetworkInterface>) override
    {
      co_return;
    }
    std::shared_ptr<llarp::EventLoopTicker>
    make_ticker() override
    {
      return nullptr;
    }
    void
    stop() override
    {
      stop_called.store(true, std::memory_order_release);
    }
    std::shared_ptr<llarp::UDPHandle>
    make_udp() override
    {
      return nullptr;
    }
    std::shared_ptr<llarp::EventLoopWakeup>
    make_waker() override
    {
      return nullptr;
    }
    std::shared_ptr<llarp::EventLoopRepeater>
    make_repeater() override
    {
      return nullptr;
    }
    bool
    inEventLoop() const override
    {
      return true;
    }
    void
    wakeup() override
    {
      if (on_wakeup)
        on_wakeup();
    }
    llarp::runtime::Task<void>
    schedule_work() override
    {
      co_return;
    }
    llarp::runtime::Task<void>
    schedule_slow_work() override
    {
      co_return;
    }
    size_t
    num_worker_threads() const override
    {
      return 0;
    }
    llarp::TCPConnectionPool&
    connection_pool() override
    {
      throw std::logic_error{"CloseAsyncTestLoop::connection_pool unused"};
    }
  };
}  // namespace

TEST_CASE("C2: EventLoop::connection_pool() is initialized and usable", "[ev]")
{
  auto loop = llarp::EventLoop::create(1, 64);
  LoopRunner runner{loop};

  auto& pool = loop->connection_pool();
#ifdef WITH_IO_URING
  auto [conn, ec] = run_on_loop(
      loop,
      [](llarp::TCPConnectionPool& p)
          -> llarp::runtime::Task<llarp::TCPConnectionPool::ConnectResult> {
        co_return co_await p.Connect(llarp::SockAddr{"127.0.0.1:9"});
      }(pool));
  CHECK(conn == nullptr);
  CHECK(ec == std::make_error_code(std::errc::operation_not_supported));
  CHECK(pool.CreateAcceptor() == nullptr);
  REQUIRE_NOTHROW(pool.CloseAll());
#else
  auto acceptor = run_on_loop(
      loop,
      [](llarp::TCPConnectionPool& p) -> llarp::runtime::Task<std::shared_ptr<llarp::TCPAcceptor>> {
        co_return p.CreateAcceptor();
      }(pool));
  CHECK(acceptor != nullptr);
  if (acceptor)
    run_on_loop(loop, [](std::shared_ptr<llarp::TCPAcceptor> a) -> llarp::runtime::Task<void> {
      a->Close();
      co_return;
    }(std::move(acceptor)));
  run_on_loop(loop, [](llarp::TCPConnectionPool& p) -> llarp::runtime::Task<void> {
    p.CloseAll();
    co_return;
  }(pool));
#endif
}

TEST_CASE("H3: Context::CloseAsync publishes closeWaiter before spawn and is idempotent", "[ev]")
{
  llarp::Context ctx;
  auto test_loop = std::make_shared<CloseAsyncTestLoop>();
  bool saw_stopping_during_spawn = false;
  test_loop->on_wakeup = [&]() {
    saw_stopping_during_spawn = ctx.IsStopping();
    test_loop->stop();
  };
  ctx.loop = test_loop;

  REQUIRE(not ctx.IsStopping());
  ctx.CloseAsync();
  CHECK(saw_stopping_during_spawn);
  CHECK(ctx.IsStopping());
  // Second CloseAsync() must be a no-op and leave state intact.
  ctx.CloseAsync();
  CHECK(ctx.IsStopping());
  CHECK(not ctx.IsUp());
  CHECK(not ctx.LooksAlive());
}

TEST_CASE("H5: Wakeup and UDPHandle Wait/Stop stress without waiter UAF", "[ev]")
{
  auto loop = llarp::EventLoop::create(1, 128);
  LoopRunner runner{loop};

  for (int i = 0; i < 40; ++i)
  {
    auto waker = run_on_loop(
        loop,
        [](llarp::EventLoop_ptr ev)
            -> llarp::runtime::Task<std::shared_ptr<llarp::EventLoopWakeup>> {
          co_return ev->make_waker();
        }(loop));

    std::atomic<bool> wait_done{false};
    loop->spawn(
        [](std::shared_ptr<llarp::EventLoopWakeup> w,
           std::atomic<bool>& done) -> llarp::runtime::Task<void> {
          (void)co_await w->Wait();
          done.store(true, std::memory_order_release);
          done.notify_all();
        }(waker, wait_done));

    std::thread stopper([waker]() {
      waker->Trigger();
      waker->Stop();
    });
    stopper.join();
    wait_done.wait(false, std::memory_order_acquire);
    waker.reset();
  }

  auto udp = run_on_loop(
      loop, [](llarp::EventLoop_ptr ev) -> llarp::runtime::Task<std::shared_ptr<llarp::UDPHandle>> {
        auto h = ev->make_udp();
        REQUIRE(h->listen(llarp::SockAddr{"127.0.0.1:0"}));
        co_return h;
      }(loop));

  std::atomic<bool> recv_done{false};
  loop->spawn(
      [](llarp::EventLoop_ptr ev,
         std::shared_ptr<llarp::UDPHandle> h,
         std::atomic<bool>& done) -> llarp::runtime::Task<void> {
        co_await ev->schedule();
        (void)co_await h->recv();
        done.store(true, std::memory_order_release);
        done.notify_all();
      }(loop, udp, recv_done));

  std::thread closer([udp]() { udp->close(); });
  closer.join();
  recv_done.wait(false, std::memory_order_acquire);
}

TEST_CASE("H6: concurrent Loop::stop, Wakeup Trigger/Stop, and UDP close/recv", "[ev]")
{
  auto loop = llarp::EventLoop::create(1, 128);
  LoopRunner runner{loop};

  auto waker = run_on_loop(
      loop,
      [](llarp::EventLoop_ptr ev) -> llarp::runtime::Task<std::shared_ptr<llarp::EventLoopWakeup>> {
        co_return ev->make_waker();
      }(loop));
  auto repeater = run_on_loop(
      loop,
      [](llarp::EventLoop_ptr ev)
          -> llarp::runtime::Task<std::shared_ptr<llarp::EventLoopRepeater>> {
        auto r = ev->make_repeater();
        r->start(500ms);
        co_return r;
      }(loop));
  auto udp = run_on_loop(
      loop, [](llarp::EventLoop_ptr ev) -> llarp::runtime::Task<std::shared_ptr<llarp::UDPHandle>> {
        auto h = ev->make_udp();
        REQUIRE(h->listen(llarp::SockAddr{"127.0.0.1:0"}));
        co_return h;
      }(loop));

  std::thread t1([waker]() {
    for (int i = 0; i < 100; ++i)
      waker->Trigger();
    waker->Stop();
  });
  std::thread t2([repeater, udp]() {
    repeater->stop();
    udp->close();
  });
  std::thread t3([loop]() { loop->stop(); });

  t1.join();
  t2.join();
  t3.join();
  runner.stop();
  SUCCEED();
}

TEST_CASE("M21: UDP socket sends and receives full 1500-byte payload", "[ev]")
{
  auto loop = llarp::EventLoop::create(1, 128);
  LoopRunner runner{loop};

  auto [sock_a, sock_b] = run_on_loop(
      loop,
      [](llarp::EventLoop_ptr ev)
          -> llarp::runtime::Task<
              std::pair<std::shared_ptr<llarp::UDPHandle>, std::shared_ptr<llarp::UDPHandle>>> {
        auto a = ev->make_udp();
        auto b = ev->make_udp();
        REQUIRE(a->listen(llarp::SockAddr{"127.0.0.1:0"}));
        REQUIRE(b->listen(llarp::SockAddr{"127.0.0.1:0"}));
        co_return {std::move(a), std::move(b)};
      }(loop));

  auto dst = sock_b->LocalAddr();
  REQUIRE(dst.has_value());

  std::vector<byte_t> payload(1500);
  for (size_t i = 0; i < payload.size(); ++i)
    payload[i] = static_cast<byte_t>(i & 0xffu);

  std::promise<std::vector<llarp::UDPPacket>> recvd;
  auto recvd_ftr = recvd.get_future();
  loop->spawn(
      [](llarp::EventLoop_ptr ev,
         std::shared_ptr<llarp::UDPHandle> b,
         std::promise<std::vector<llarp::UDPPacket>>& out) -> llarp::runtime::Task<void> {
        co_await ev->schedule();
        out.set_value(co_await b->recv());
      }(loop, sock_b, recvd));

  const bool sent = run_on_loop(
      loop,
      [](std::shared_ptr<llarp::UDPHandle> a,
         llarp::SockAddr to,
         std::vector<byte_t> buf) -> llarp::runtime::Task<bool> {
        co_return co_await a->send(to, buf);
      }(sock_a, *dst, payload));
  CHECK(sent);

  REQUIRE(recvd_ftr.wait_for(2s) == std::future_status::ready);
  const auto packets = recvd_ftr.get();
  REQUIRE(not packets.empty());
  CHECK(packets.front().buf.sz == payload.size());
  CHECK(std::memcmp(packets.front().buf.buf.get(), payload.data(), payload.size()) == 0);

  sock_a->close();
  sock_b->close();
}

TEST_CASE("M22: EventLoop::sleep with zero or negative delay resumes on actor", "[ev]")
{
  auto loop = llarp::EventLoop::create(1, 128);
  LoopRunner runner{loop};
  llarp::runtime::Actor actor;
  actor.start("test-sleep-zero");

  const bool zero_ok = run_on_loop(
      loop, [](llarp::EventLoop_ptr ev, llarp::runtime::Actor& a) -> llarp::runtime::Task<bool> {
        co_await ev->sleep(0ms, a);
        co_return a.on_actor();
      }(loop, actor));
  CHECK(zero_ok);

  const bool neg_ok = run_on_loop(
      loop, [](llarp::EventLoop_ptr ev, llarp::runtime::Actor& a) -> llarp::runtime::Task<bool> {
        co_await ev->sleep(-10ms, a);
        co_return a.on_actor();
      }(loop, actor));
  CHECK(neg_ok);

  actor.stop();
}

#ifdef WITH_LIBUV
TEST_CASE("H4: libuv off-loop handle close and Loop::stop wakeup drain", "[ev]")
{
  auto loop = std::make_shared<llarp::uv::Loop>(64, 1);
  LoopRunner runner{loop};

  std::array<int, 2> fds{-1, -1};
  REQUIRE(::pipe(fds.data()) == 0);

  const int read_fd = fds[0];
  auto [waker, repeater, poller] = run_on_loop(
      loop,
      [read_fd](llarp::EventLoop_ptr ev) -> llarp::runtime::Task<std::tuple<
                                             std::shared_ptr<llarp::EventLoopWakeup>,
                                             std::shared_ptr<llarp::EventLoopRepeater>,
                                             std::shared_ptr<llarp::EventLoopPoller>>> {
        auto w = ev->make_waker();
        auto r = ev->make_repeater();
        r->start(250ms);
        auto p = ev->add_poller(read_fd);
        co_return {std::move(w), std::move(r), std::move(p)};
      }(loop));

  std::atomic<bool> stop_hammer{false};
  std::weak_ptr<llarp::EventLoopWakeup> weak_waker = waker;
  std::thread hammer([loop, weak_waker, &stop_hammer]() {
    while (not stop_hammer.load(std::memory_order_acquire))
    {
      if (auto w = weak_waker.lock())
        w->Trigger();
      static_cast<llarp::EventLoop&>(*loop).wakeup();
    }
  });

  std::this_thread::sleep_for(10ms);
  waker.reset();
  repeater->stop();
  repeater.reset();
  poller->close();
  poller.reset();
  loop->stop();
  stop_hammer.store(true, std::memory_order_release);
  hammer.join();
  runner.stop();

  ::close(fds[0]);
  ::close(fds[1]);
  SUCCEED();
}

TEST_CASE("M25: libuv TCP errors use libuv error category instead of negative errno", "[ev]")
{
  auto loop = std::make_shared<llarp::uv::Loop>(64, 1);
  LoopRunner runner{loop};

  struct ConnectOutcome
  {
    llarp::TCPConnectionPool::ConnectResult res;
    int loop_errno;
  };

  auto outcome =
      run_on_loop(loop, [](llarp::EventLoop_ptr ev) -> llarp::runtime::Task<ConnectOutcome> {
        errno = 0;
        // 192.0.2.1 (TEST-NET-1) is not assigned locally, so Bind() fails with UV_EADDRNOTAVAIL.
        auto res = co_await ev->connection_pool().Connect(
            llarp::SockAddr{"127.0.0.1:1"}, llarp::SockAddr{"192.0.2.1:12345"});
        co_return ConnectOutcome{.res = std::move(res), .loop_errno = errno};
      }(loop));

  const auto& [conn, ec] = outcome.res;
  CHECK(outcome.loop_errno >= 0);
  CHECK(conn == nullptr);
  CHECK(ec);
  CHECK(ec.value() < 0);
  CHECK(std::string_view{ec.category().name()} == "libuv");
  CHECK(ec.message() == uv_strerror(ec.value()));
}

TEST_CASE("libuv Loop clamps m_WorkCalls capacity when worker_threads is 0", "[ev]")
{
  auto loop = std::make_shared<llarp::uv::Loop>(64, 0);
  LoopRunner runner{loop};
  CHECK(loop->num_worker_threads() == 0);
  runner.stop();
}

TEST_CASE("H7: libuv UDPHandle::send returns false when logic queue is full off-loop", "[ev]")
{
  auto loop = std::make_shared<llarp::uv::Loop>(1, 1);
  LoopRunner runner{loop};

  auto udp = run_on_loop(
      loop, [](llarp::EventLoop_ptr ev) -> llarp::runtime::Task<std::shared_ptr<llarp::UDPHandle>> {
        auto h = ev->make_udp();
        REQUIRE(h->listen(llarp::SockAddr{"127.0.0.1:0"}));
        co_return h;
      }(loop));

  std::atomic<bool> loop_blocked{false};
  std::atomic<bool> release_loop{false};
  loop->spawn(
      [](llarp::EventLoop_ptr ev,
         std::atomic<bool>& blocked,
         std::atomic<bool>& release) -> llarp::runtime::Task<void> {
        co_await ev->schedule();
        blocked.store(true, std::memory_order_release);
        blocked.notify_all();
        release.wait(false, std::memory_order_acquire);
      }(loop, loop_blocked, release_loop));
  loop_blocked.wait(false, std::memory_order_acquire);

  // Fill the 1-slot logic queue while the event loop thread is blocked.
  std::atomic<bool> filler_ran{false};
  loop->spawn([](llarp::EventLoop_ptr ev, std::atomic<bool>& ran) -> llarp::runtime::Task<void> {
    co_await ev->schedule_soon();
    ran.store(true, std::memory_order_release);
    ran.notify_all();
  }(loop, filler_ran));

  std::array<byte_t, 8> payload{};
  auto send_task = udp->send(llarp::SockAddr{"127.0.0.1:9"}, payload);
  auto h = send_task.release();
  REQUIRE(h);
  h.resume();
  CHECK(h.done());
  REQUIRE(h.promise().value.has_value());
  CHECK(not *h.promise().value);
  h.destroy();

  release_loop.store(true, std::memory_order_release);
  release_loop.notify_all();
  filler_ran.wait(false, std::memory_order_acquire);
  udp->close();
}

TEST_CASE("EventLoop::sleep exits cleanly when resume actor stops during sleep", "[ev]")
{
  auto loop = std::make_shared<llarp::uv::Loop>(64, 1);
  LoopRunner runner{loop};

  llarp::runtime::Actor actor;
  actor.start("test-sleep-stop");

  std::promise<bool> on_actor_after_sleep;
  auto fut = on_actor_after_sleep.get_future();
  loop->spawn(
      [](llarp::EventLoop_ptr ev,
         llarp::runtime::Actor& a,
         std::promise<bool> p) -> llarp::runtime::Task<void> {
        co_await ev->sleep(50ms, a);
        p.set_value(a.on_actor());
      }(loop, actor, std::move(on_actor_after_sleep)));

  // Stop the resume actor while the sleep timer is still pending.
  std::this_thread::sleep_for(10ms);
  actor.stop();

  REQUIRE(fut.wait_for(2s) == std::future_status::ready);
  CHECK_FALSE(fut.get());

  // Zero-delay sleep targeting an already-stopped actor also exits cleanly without throwing.
  const bool zero_on_stopped = run_on_loop(
      loop, [](llarp::EventLoop_ptr ev, llarp::runtime::Actor& a) -> llarp::runtime::Task<bool> {
        co_await ev->sleep(0ms, a);
        co_return a.on_actor();
      }(loop, actor));
  CHECK_FALSE(zero_on_stopped);
}

TEST_CASE("libuv Loop raw handle and destructor cleanup without run()", "[ev]")
{
  auto loop = std::make_shared<llarp::uv::Loop>(64, 1);
  CHECK(loop->raw() != nullptr);

  auto waker = loop->make_waker();
  auto repeater = loop->make_repeater();
  repeater->start(500ms);
  REQUIRE(waker != nullptr);
  REQUIRE(repeater != nullptr);

  // Destroying Loop without calling run() must cleanly close all handles and join threads.
  waker.reset();
  repeater.reset();
  loop.reset();
  SUCCEED();
}

TEST_CASE("libuv UVWakeup Trigger wakes Wait and Stop terminates Wait", "[ev]")
{
  auto loop = std::make_shared<llarp::uv::Loop>(64, 1);
  LoopRunner runner{loop};

  auto waker = run_on_loop(
      loop,
      [](llarp::EventLoop_ptr ev) -> llarp::runtime::Task<std::shared_ptr<llarp::EventLoopWakeup>> {
        co_return ev->make_waker();
      }(loop));

  std::promise<void> first_armed;
  auto first_armed_fut = first_armed.get_future();
  std::promise<bool> first_wake;
  auto first_fut = first_wake.get_future();
  loop->spawn(
      [](llarp::EventLoop_ptr ev,
         std::shared_ptr<llarp::EventLoopWakeup> w,
         std::promise<void> ready,
         std::promise<bool> p) -> llarp::runtime::Task<void> {
        co_await ev->schedule();
        ready.set_value();
        p.set_value(co_await w->Wait());
      }(loop, waker, std::move(first_armed), std::move(first_wake)));

  // Trigger from off-loop thread once Wait() is armed.
  REQUIRE(first_armed_fut.wait_for(2s) == std::future_status::ready);
  waker->Trigger();
  REQUIRE(first_fut.wait_for(2s) == std::future_status::ready);
  CHECK(first_fut.get());

  // Stop wakes a suspended Wait() with false, and subsequent Wait() returns false.
  std::promise<void> stop_armed;
  auto stop_armed_fut = stop_armed.get_future();
  std::promise<bool> stop_wake;
  auto stop_fut = stop_wake.get_future();
  loop->spawn(
      [](llarp::EventLoop_ptr ev,
         std::shared_ptr<llarp::EventLoopWakeup> w,
         std::promise<void> ready,
         std::promise<bool> p) -> llarp::runtime::Task<void> {
        co_await ev->schedule();
        ready.set_value();
        p.set_value(co_await w->Wait());
      }(loop, waker, std::move(stop_armed), std::move(stop_wake)));

  REQUIRE(stop_armed_fut.wait_for(2s) == std::future_status::ready);
  waker->Stop();
  REQUIRE(stop_fut.wait_for(2s) == std::future_status::ready);
  CHECK_FALSE(stop_fut.get());

  const bool after_stop = run_on_loop(
      loop, [](std::shared_ptr<llarp::EventLoopWakeup> w) -> llarp::runtime::Task<bool> {
        co_return co_await w->Wait();
      }(waker));
  CHECK_FALSE(after_stop);
}

TEST_CASE("libuv UVRepeater fires periodically and wakes on stop or loop shutdown", "[ev]")
{
  auto loop = std::make_shared<llarp::uv::Loop>(64, 1);
  LoopRunner runner{loop};

  auto repeater = run_on_loop(
      loop,
      [](llarp::EventLoop_ptr ev)
          -> llarp::runtime::Task<std::shared_ptr<llarp::EventLoopRepeater>> {
        auto r = ev->make_repeater();
        r->start(10ms);
        co_return r;
      }(loop));

  const int ticks = run_on_loop(
      loop, [](std::shared_ptr<llarp::EventLoopRepeater> r) -> llarp::runtime::Task<int> {
        int count = 0;
        for (int i = 0; i < 3; ++i)
        {
          if (not co_await r->Wait())
            break;
          ++count;
        }
        co_return count;
      }(repeater));
  CHECK(ticks == 3);
  repeater->stop();
  repeater.reset();

  // A fresh active repeater must be closed and wake its waiter with false when the loop stops.
  auto shutdown_repeater = run_on_loop(
      loop,
      [](llarp::EventLoop_ptr ev)
          -> llarp::runtime::Task<std::shared_ptr<llarp::EventLoopRepeater>> {
        auto r = ev->make_repeater();
        r->start(5s);
        co_return r;
      }(loop));

  std::promise<void> armed;
  auto armed_fut = armed.get_future();
  std::promise<bool> shutdown_wake;
  auto shutdown_fut = shutdown_wake.get_future();
  loop->spawn(
      [](llarp::EventLoop_ptr ev,
         std::shared_ptr<llarp::EventLoopRepeater> r,
         std::promise<void> ready,
         std::promise<bool> p) -> llarp::runtime::Task<void> {
        co_await ev->schedule();
        ready.set_value();
        p.set_value(co_await r->Wait());
      }(loop, shutdown_repeater, std::move(armed), std::move(shutdown_wake)));

  REQUIRE(armed_fut.wait_for(2s) == std::future_status::ready);
  runner.stop();
  REQUIRE(shutdown_fut.wait_for(2s) == std::future_status::ready);
  CHECK_FALSE(shutdown_fut.get());
}

TEST_CASE("libuv Poller detects readable fd, wakes on close, and rejects invalid fd", "[ev]")
{
  auto loop = std::make_shared<llarp::uv::Loop>(64, 1);
  LoopRunner runner{loop};

  CHECK_THROWS_AS(
      run_on_loop(
          loop,
          [](llarp::EventLoop_ptr ev) -> llarp::runtime::Task<void> {
            (void)ev->add_poller(-1);
            co_return;
          }(loop)),
      std::runtime_error);

  std::array<int, 2> fds{-1, -1};
  REQUIRE(::pipe(fds.data()) == 0);

  const int read_fd = fds[0];
  auto poller = run_on_loop(
      loop,
      [](llarp::EventLoop_ptr ev,
         int fd) -> llarp::runtime::Task<std::shared_ptr<llarp::EventLoopPoller>> {
        co_return ev->add_poller(fd);
      }(loop, read_fd));

  std::promise<void> readable_armed;
  auto readable_armed_fut = readable_armed.get_future();
  std::promise<std::tuple<bool, ssize_t, char>> readable_wake;
  auto readable_fut = readable_wake.get_future();
  loop->spawn(
      [](llarp::EventLoop_ptr ev,
         std::shared_ptr<llarp::EventLoopPoller> pol,
         int fd,
         std::promise<void> ready,
         std::promise<std::tuple<bool, ssize_t, char>> p) -> llarp::runtime::Task<void> {
        co_await ev->schedule();
        ready.set_value();
        const bool ok = co_await pol->Wait();
        ssize_t nread = -1;
        char out = 0;
        if (ok)
          nread = ::read(fd, &out, 1);
        p.set_value({ok, nread, out});
      }(loop, poller, read_fd, std::move(readable_armed), std::move(readable_wake)));

  REQUIRE(readable_armed_fut.wait_for(2s) == std::future_status::ready);
  const char byte = 'x';
  REQUIRE(::write(fds[1], &byte, 1) == 1);
  REQUIRE(readable_fut.wait_for(2s) == std::future_status::ready);
  const auto [ok, nread, out] = readable_fut.get();
  CHECK(ok);
  CHECK(nread == 1);
  CHECK(out == 'x');

  std::promise<void> close_armed;
  auto close_armed_fut = close_armed.get_future();
  std::promise<bool> close_wake;
  auto close_fut = close_wake.get_future();
  loop->spawn(
      [](llarp::EventLoop_ptr ev,
         std::shared_ptr<llarp::EventLoopPoller> pol,
         std::promise<void> ready,
         std::promise<bool> p) -> llarp::runtime::Task<void> {
        co_await ev->schedule();
        ready.set_value();
        p.set_value(co_await pol->Wait());
      }(loop, poller, std::move(close_armed), std::move(close_wake)));

  REQUIRE(close_armed_fut.wait_for(2s) == std::future_status::ready);
  poller->close();
  REQUIRE(close_fut.wait_for(2s) == std::future_status::ready);
  CHECK_FALSE(close_fut.get());

  runner.stop();
  CHECK(loop->raw() == nullptr);
  CHECK_THROWS_AS(loop->make_waker(), std::runtime_error);
  CHECK_THROWS_AS(loop->make_repeater(), std::runtime_error);
  CHECK_THROWS_AS(loop->make_ticker(), std::runtime_error);
  CHECK_THROWS_AS(loop->add_poller(fds[0]), std::runtime_error);
  CHECK_THROWS_AS(loop->connection_pool().CreateAcceptor(), std::runtime_error);
  ::close(fds[0]);
  ::close(fds[1]);
}

TEST_CASE("libuv sleep_on_loop completes normally and wakes cleanly on Loop::stop", "[ev]")
{
  auto loop = std::make_shared<llarp::uv::Loop>(64, 1);
  LoopRunner runner{loop};

  const auto start = std::chrono::steady_clock::now();
  run_on_loop(
      loop, [](std::shared_ptr<llarp::uv::Loop> ev) -> llarp::runtime::Task<void> {
        co_await ev->sleep_on_loop(20ms);
      }(loop));
  const auto elapsed = std::chrono::steady_clock::now() - start;
  CHECK(elapsed >= 10ms);

  // A pending long sleep must be resumed exactly once and shutdown promptly when the loop stops.
  std::promise<void> armed;
  auto armed_fut = armed.get_future();
  std::atomic<int> resume_count{0};
  std::promise<void> long_sleep_done;
  auto long_sleep_fut = long_sleep_done.get_future();
  loop->spawn(
      [](std::shared_ptr<llarp::uv::Loop> ev,
         std::promise<void> ready,
         std::atomic<int>& count,
         std::promise<void> p) -> llarp::runtime::Task<void> {
        co_await ev->schedule();
        ready.set_value();
        co_await ev->sleep_on_loop(5s);
        count.fetch_add(1, std::memory_order_acq_rel);
        p.set_value();
      }(loop, std::move(armed), resume_count, std::move(long_sleep_done)));

  REQUIRE(armed_fut.wait_for(2s) == std::future_status::ready);
  const auto stop_start = std::chrono::steady_clock::now();
  runner.stop();
  REQUIRE(long_sleep_fut.wait_for(2s) == std::future_status::ready);
  CHECK(std::chrono::steady_clock::now() - stop_start < 1s);
  CHECK(resume_count.load(std::memory_order_acquire) == 1);
}

TEST_CASE("libuv CheckHandle drives EventLoopTicker on IO cycle completion", "[ev]")
{
  auto loop = std::make_shared<llarp::uv::Loop>(64, 1);
  LoopRunner runner{loop};

  auto [ticker, waker] = run_on_loop(
      loop,
      [](llarp::EventLoop_ptr ev)
          -> llarp::runtime::Task<std::pair<
              std::shared_ptr<llarp::EventLoopTicker>,
              std::shared_ptr<llarp::EventLoopWakeup>>> {
        co_return {ev->make_ticker(), ev->make_waker()};
      }(loop));

  std::promise<void> tick_armed;
  auto tick_armed_fut = tick_armed.get_future();
  std::promise<bool> tick_wake;
  auto tick_fut = tick_wake.get_future();
  loop->spawn(
      [](llarp::EventLoop_ptr ev,
         std::shared_ptr<llarp::EventLoopTicker> t,
         std::promise<void> ready,
         std::promise<bool> p) -> llarp::runtime::Task<void> {
        co_await ev->schedule();
        ready.set_value();
        p.set_value(co_await t->Wait());
      }(loop, ticker, std::move(tick_armed), std::move(tick_wake)));

  // Triggering the waker marks the IO cycle dirty, causing uv_check_t to wake the ticker.
  REQUIRE(tick_armed_fut.wait_for(2s) == std::future_status::ready);
  waker->Trigger();
  REQUIRE(tick_fut.wait_for(2s) == std::future_status::ready);
  CHECK(tick_fut.get());

  std::promise<void> stop_armed;
  auto stop_armed_fut = stop_armed.get_future();
  std::promise<bool> stop_wake;
  auto stop_fut = stop_wake.get_future();
  loop->spawn(
      [](llarp::EventLoop_ptr ev,
         std::shared_ptr<llarp::EventLoopTicker> t,
         std::promise<void> ready,
         std::promise<bool> p) -> llarp::runtime::Task<void> {
        co_await ev->schedule();
        ready.set_value();
        p.set_value(co_await t->Wait());
      }(loop, ticker, std::move(stop_armed), std::move(stop_wake)));

  REQUIRE(stop_armed_fut.wait_for(2s) == std::future_status::ready);
  run_on_loop(
      loop, [](std::shared_ptr<llarp::EventLoopTicker> t) -> llarp::runtime::Task<void> {
        t->stop();
        co_return;
      }(ticker));
  REQUIRE(stop_fut.wait_for(2s) == std::future_status::ready);
  CHECK_FALSE(stop_fut.get());
}

TEST_CASE("libuv shutdown closes open TCP acceptors and connections without UAF", "[ev]")
{
  auto loop = std::make_shared<llarp::uv::Loop>(64, 1);
  LoopRunner runner{loop};

  auto acceptor = run_on_loop(
      loop,
      [](llarp::EventLoop_ptr ev) -> llarp::runtime::Task<std::shared_ptr<llarp::TCPAcceptor>> {
        co_return ev->connection_pool().CreateAcceptor();
      }(loop));
  REQUIRE(acceptor != nullptr);
  REQUIRE(run_on_loop(
      loop, [](std::shared_ptr<llarp::TCPAcceptor> a) -> llarp::runtime::Task<bool> {
        co_return a->Bind(llarp::SockAddr{"127.0.0.1:0"});
      }(acceptor)));
  const auto bound_addr = acceptor->LocalAddr();
  REQUIRE(bound_addr.has_value());
  REQUIRE(bound_addr->getPort() != 0);

  // Establish a real connected client + accepted server connection pair and leave all three open.
  auto [client_conn, client_ec] = run_on_loop(
      loop,
      [](llarp::EventLoop_ptr ev,
         llarp::SockAddr dst) -> llarp::runtime::Task<llarp::TCPConnectionPool::ConnectResult> {
        co_return co_await ev->connection_pool().Connect(dst);
      }(loop, *bound_addr));
  REQUIRE_FALSE(client_ec);
  REQUIRE(client_conn != nullptr);

  auto [server_conn, server_ec] = run_on_loop(
      loop,
      [](std::shared_ptr<llarp::TCPAcceptor> a)
          -> llarp::runtime::Task<llarp::TCPAcceptor::AcceptResult> {
        co_return co_await a->Accept();
      }(acceptor));
  REQUIRE_FALSE(server_ec);
  REQUIRE(server_conn != nullptr);

  std::promise<void> accept_armed;
  auto accept_armed_fut = accept_armed.get_future();
  std::promise<std::error_code> accept_ec;
  auto accept_ec_fut = accept_ec.get_future();
  loop->spawn(
      [](llarp::EventLoop_ptr ev,
         std::shared_ptr<llarp::TCPAcceptor> a,
         std::promise<void> ready,
         std::promise<std::error_code> p) -> llarp::runtime::Task<void> {
        co_await ev->schedule();
        ready.set_value();
        auto [accepted, ec] = co_await a->Accept();
        (void)accepted;
        p.set_value(ec);
      }(loop, acceptor, std::move(accept_armed), std::move(accept_ec)));

  REQUIRE(accept_armed_fut.wait_for(2s) == std::future_status::ready);

  // Stop and destroy the loop while retaining acceptor + both TCP connections; shutdown must
  // close all of them cleanly so uv_loop_close() succeeds and later destruction cannot UAF.
  runner.stop();
  REQUIRE(accept_ec_fut.wait_for(2s) == std::future_status::ready);
  CHECK(accept_ec_fut.get() == std::error_code{ESHUTDOWN, std::generic_category()});
  CHECK(loop->raw() == nullptr);
  CHECK(loop->tracked_handle_count() == 0);

  // Destroy the loop before releasing the retained TCP handles (would UAF if unclosed).
  loop.reset();
  runner.loop.reset();
  acceptor.reset();
  client_conn.reset();
  server_conn.reset();
  SUCCEED();
}

TEST_CASE("libuv prune_expired_handles reclaims expired repeaters, wakers, and TCP entries", "[ev]")
{
  auto loop = std::make_shared<llarp::uv::Loop>(64, 1);
  LoopRunner runner{loop};

  auto [ticker, waker] = run_on_loop(
      loop,
      [](llarp::EventLoop_ptr ev)
          -> llarp::runtime::Task<std::pair<
              std::shared_ptr<llarp::EventLoopTicker>,
              std::shared_ptr<llarp::EventLoopWakeup>>> {
        co_return {ev->make_ticker(), ev->make_waker()};
      }(loop));

  const size_t baseline = run_on_loop(
      loop, [](std::shared_ptr<llarp::uv::Loop> ev) -> llarp::runtime::Task<size_t> {
        co_return ev->tracked_handle_count();
      }(loop));

  const auto [after_churn, tcp_churned] = run_on_loop(
      loop,
      [](std::shared_ptr<llarp::uv::Loop> ev) -> llarp::runtime::Task<std::pair<size_t, bool>> {
        auto& pool = ev->connection_pool();
        bool did_tcp = false;
        auto listener = pool.CreateAcceptor();
        if (listener->Bind(llarp::SockAddr{"127.0.0.1:0"}))
        {
          if (const auto addr = listener->LocalAddr())
          {
            auto [client, ec] = co_await pool.Connect(*addr);
            auto [server, aec] = co_await listener->Accept();
            did_tcp = (not ec and client != nullptr and not aec and server != nullptr);
            if (client)
              co_await client->Close();
            if (server)
              co_await server->Close();
          }
        }
        listener->Close();

        for (int i = 0; i < 10; ++i)
        {
          auto r = ev->make_repeater();
          auto w = ev->make_waker();
          auto a = pool.CreateAcceptor();
          r->stop();
          w->Stop();
          a->Close();
        }
        co_return {ev->tracked_handle_count(), did_tcp};
      }(loop));
  CHECK(tcp_churned);
  CHECK(after_churn >= baseline + 30);

  // Trigger two IO cycles via the ticker so every async OnClose completes and
  // uv_check_t invokes io_cycle_complete() -> prune_expired_handles() afterwards.
  for (int cycle = 0; cycle < 2; ++cycle)
  {
    std::promise<void> tick_armed;
    auto tick_armed_fut = tick_armed.get_future();
    std::promise<bool> tick_done;
    auto tick_done_fut = tick_done.get_future();
    loop->spawn(
        [](llarp::EventLoop_ptr ev,
           std::shared_ptr<llarp::EventLoopTicker> t,
           std::promise<void> ready,
           std::promise<bool> p) -> llarp::runtime::Task<void> {
          co_await ev->schedule();
          ready.set_value();
          p.set_value(co_await t->Wait());
        }(loop, ticker, std::move(tick_armed), std::move(tick_done)));

    REQUIRE(tick_armed_fut.wait_for(2s) == std::future_status::ready);
    waker->Trigger();
    REQUIRE(tick_done_fut.wait_for(2s) == std::future_status::ready);
    CHECK(tick_done_fut.get());
  }

  const size_t after_prune = run_on_loop(
      loop, [](std::shared_ptr<llarp::uv::Loop> ev) -> llarp::runtime::Task<size_t> {
        co_return ev->tracked_handle_count();
      }(loop));
  CHECK(after_prune == baseline);
}

TEST_CASE("libuv schedule_soon off-loop stress completes without awaiter UAF", "[ev]")
{
  auto loop = std::make_shared<llarp::uv::Loop>(256, 1);
  LoopRunner runner{loop};

  constexpr int num_threads = 4;
  constexpr int per_thread = 50;
  std::atomic<int> completed{0};
  std::atomic<int> on_loop_count{0};
  std::promise<void> all_done;
  auto all_done_fut = all_done.get_future();

  std::vector<std::thread> producers;
  producers.reserve(num_threads);
  for (int t = 0; t < num_threads; ++t)
  {
    producers.emplace_back([loop, &completed, &on_loop_count, &all_done]() {
      for (int i = 0; i < per_thread; ++i)
      {
        loop->spawn(
            [](llarp::EventLoop_ptr ev,
               std::atomic<int>& done_count,
               std::atomic<int>& loop_hits,
               std::promise<void>& finish) -> llarp::runtime::Task<void> {
              co_await ev->schedule_soon();
              if (ev->inEventLoop())
                loop_hits.fetch_add(1, std::memory_order_relaxed);
              if (done_count.fetch_add(1, std::memory_order_acq_rel) + 1
                  == num_threads * per_thread)
                finish.set_value();
            }(loop, completed, on_loop_count, all_done));
      }
    });
  }
  for (auto& t : producers)
    t.join();

  REQUIRE(all_done_fut.wait_for(5s) == std::future_status::ready);
  CHECK(completed.load(std::memory_order_acquire) == num_threads * per_thread);
  CHECK(on_loop_count.load(std::memory_order_acquire) == num_threads * per_thread);
}

TEST_CASE("libuv UVWakeup::Stop on loop thread survives waiter dropping last ref", "[ev]")
{
  auto loop = std::make_shared<llarp::uv::Loop>(64, 1);
  LoopRunner runner{loop};

  struct Holder
  {
    std::shared_ptr<llarp::EventLoopWakeup> waker;
  };
  auto holder = std::make_shared<Holder>();
  holder->waker = run_on_loop(
      loop,
      [](llarp::EventLoop_ptr ev) -> llarp::runtime::Task<std::shared_ptr<llarp::EventLoopWakeup>> {
        co_return ev->make_waker();
      }(loop));
  std::weak_ptr<llarp::EventLoopWakeup> weak_waker = holder->waker;

  std::promise<void> armed;
  auto armed_fut = armed.get_future();
  std::promise<bool> wait_res;
  auto wait_fut = wait_res.get_future();
  loop->spawn(
      [](llarp::EventLoop_ptr ev,
         std::shared_ptr<Holder> h,
         std::promise<void> ready,
         std::promise<bool> p) -> llarp::runtime::Task<void> {
        co_await ev->schedule();
        auto w = h->waker;
        ready.set_value();
        const bool ok = co_await w->Wait();
        // Drop both references inside the resumed waiter while Stop() is still on the stack.
        w.reset();
        h->waker.reset();
        p.set_value(ok);
      }(loop, holder, std::move(armed), std::move(wait_res)));

  REQUIRE(armed_fut.wait_for(2s) == std::future_status::ready);
  run_on_loop(
      loop, [](std::shared_ptr<Holder> h) -> llarp::runtime::Task<void> {
        if (auto* raw = h->waker.get())
          raw->Stop();
        co_return;
      }(holder));

  REQUIRE(wait_fut.wait_for(2s) == std::future_status::ready);
  CHECK_FALSE(wait_fut.get());
  CHECK(weak_waker.expired());
}

TEST_CASE("libuv off-loop TCP handle destruction and Close are race-free", "[ev]")
{
  auto loop = std::make_shared<llarp::uv::Loop>(64, 1);
  LoopRunner runner{loop};

  auto acceptor = run_on_loop(
      loop,
      [](llarp::EventLoop_ptr ev) -> llarp::runtime::Task<std::shared_ptr<llarp::TCPAcceptor>> {
        co_return ev->connection_pool().CreateAcceptor();
      }(loop));
  REQUIRE(run_on_loop(
      loop, [](std::shared_ptr<llarp::TCPAcceptor> a) -> llarp::runtime::Task<bool> {
        co_return a->Bind(llarp::SockAddr{"127.0.0.1:0"});
      }(acceptor)));
  const auto addr = acceptor->LocalAddr();
  REQUIRE(addr.has_value());

  auto [client, client_ec] = run_on_loop(
      loop,
      [](llarp::EventLoop_ptr ev,
         llarp::SockAddr dst) -> llarp::runtime::Task<llarp::TCPConnectionPool::ConnectResult> {
        co_return co_await ev->connection_pool().Connect(dst);
      }(loop, *addr));
  REQUIRE_FALSE(client_ec);
  REQUIRE(client != nullptr);

  auto [server, server_ec] = run_on_loop(
      loop,
      [](std::shared_ptr<llarp::TCPAcceptor> a)
          -> llarp::runtime::Task<llarp::TCPAcceptor::AcceptResult> {
        co_return co_await a->Accept();
      }(acceptor));
  REQUIRE_FALSE(server_ec);
  REQUIRE(server != nullptr);

  // Drop unclosed TCP handles directly on the off-loop test thread while loop is running.
  client.reset();
  server.reset();
  acceptor.reset();

  // Also test off-loop Close() on an acceptor and connection.
  auto acceptor2 = run_on_loop(
      loop,
      [](llarp::EventLoop_ptr ev) -> llarp::runtime::Task<std::shared_ptr<llarp::TCPAcceptor>> {
        co_return ev->connection_pool().CreateAcceptor();
      }(loop));
  acceptor2->Close();
  acceptor2.reset();

  // Flush loop work so async closes execute before shutdown.
  run_on_loop(loop, []() -> llarp::runtime::Task<void> { co_return; }());

  runner.stop();
  CHECK(loop->raw() == nullptr);
  CHECK(loop->tracked_handle_count() == 0);
}

TEST_CASE("libuv io_cycle_complete survives re-entrant make_ticker during Tick", "[ev]")
{
  auto loop = std::make_shared<llarp::uv::Loop>(64, 1);
  LoopRunner runner{loop};

  auto [ticker, waker] = run_on_loop(
      loop,
      [](llarp::EventLoop_ptr ev)
          -> llarp::runtime::Task<std::pair<
              std::shared_ptr<llarp::EventLoopTicker>,
              std::shared_ptr<llarp::EventLoopWakeup>>> {
        co_return {ev->make_ticker(), ev->make_waker()};
      }(loop));

  std::promise<void> armed;
  auto armed_fut = armed.get_future();
  std::promise<size_t> created_prom;
  auto created_fut = created_prom.get_future();
  loop->spawn(
      [](llarp::EventLoop_ptr ev,
         std::shared_ptr<llarp::EventLoopTicker> t,
         std::promise<void> ready,
         std::promise<size_t> p) -> llarp::runtime::Task<void> {
        co_await ev->schedule();
        ready.set_value();
        const bool ok = co_await t->Wait();
        std::vector<std::shared_ptr<llarp::EventLoopTicker>> extra;
        if (ok)
        {
          // Force m_tickers reallocation inside io_cycle_complete().
          for (int i = 0; i < 64; ++i)
            extra.emplace_back(ev->make_ticker());
        }
        p.set_value(extra.size());
      }(loop, ticker, std::move(armed), std::move(created_prom)));

  REQUIRE(armed_fut.wait_for(2s) == std::future_status::ready);
  waker->Trigger();
  REQUIRE(created_fut.wait_for(2s) == std::future_status::ready);
  CHECK(created_fut.get() == 64);
}

TEST_CASE("libuv concurrent schedule_soon during Loop::stop never strands coroutines", "[ev]")
{
  auto loop = std::make_shared<llarp::uv::Loop>(128, 1);
  std::weak_ptr<llarp::uv::Loop> weak_loop = loop;
  LoopRunner runner{loop};

  constexpr int num_threads = 4;
  constexpr int per_thread = 40;
  std::atomic<int> finished{0};
  std::atomic<bool> go{false};

  std::vector<std::thread> producers;
  producers.reserve(num_threads);
  for (int t = 0; t < num_threads; ++t)
  {
    producers.emplace_back([loop, &go, &finished]() {
      while (not go.load(std::memory_order_acquire))
        std::this_thread::yield();
      for (int i = 0; i < per_thread; ++i)
      {
        loop->spawn(
            [](llarp::EventLoop_ptr ev, std::atomic<int>& done) -> llarp::runtime::Task<void> {
              co_await ev->schedule_soon();
              done.fetch_add(1, std::memory_order_acq_rel);
            }(loop, finished));
      }
    });
  }

  go.store(true, std::memory_order_release);
  runner.stop();
  for (auto& t : producers)
    t.join();

  CHECK(finished.load(std::memory_order_acquire) == num_threads * per_thread);
  CHECK(loop->raw() == nullptr);
  loop.reset();
  runner.loop.reset();
  CHECK(weak_loop.expired());
}

TEST_CASE("libuv handle creation rejects off-loop callers while running", "[ev]")
{
  auto loop = std::make_shared<llarp::uv::Loop>(64, 1);
  LoopRunner runner{loop};

  // Ensure the loop thread has started and published its thread id.
  run_on_loop(loop, []() -> llarp::runtime::Task<void> { co_return; }());

  std::array<int, 2> fds{-1, -1};
  REQUIRE(::pipe(fds.data()) == 0);

  CHECK_THROWS_AS(loop->make_waker(), std::logic_error);
  CHECK_THROWS_AS(loop->make_repeater(), std::logic_error);
  CHECK_THROWS_AS(loop->make_ticker(), std::logic_error);
  CHECK_THROWS_AS(loop->add_poller(fds[0]), std::logic_error);
  CHECK_THROWS_AS(loop->connection_pool().CreateAcceptor(), std::logic_error);

  ::close(fds[0]);
  ::close(fds[1]);
}

TEST_CASE("libuv off-loop Loop::stop succeeds even when m_LogicCalls queue is full", "[ev]")
{
  auto loop = std::make_shared<llarp::uv::Loop>(1, 1);
  LoopRunner runner{loop};

  std::atomic<bool> loop_blocked{false};
  std::atomic<bool> release_loop{false};
  loop->spawn(
      [](llarp::EventLoop_ptr ev,
         std::atomic<bool>& blocked,
         std::atomic<bool>& release) -> llarp::runtime::Task<void> {
        co_await ev->schedule();
        blocked.store(true, std::memory_order_release);
        blocked.notify_all();
        release.wait(false, std::memory_order_acquire);
      }(loop, loop_blocked, release_loop));
  loop_blocked.wait(false, std::memory_order_acquire);

  // Fill the single-slot m_LogicCalls queue so schedule_soon() fails with QueueFull.
  std::atomic<bool> filler_ran{false};
  loop->spawn([](llarp::EventLoop_ptr ev, std::atomic<bool>& ran) -> llarp::runtime::Task<void> {
    co_await ev->schedule_soon();
    ran.store(true, std::memory_order_release);
  }(loop, filler_ran));

  // Off-loop stop() must not be lost when m_LogicCalls is full; join directly without calling
  // runner.stop() so a second stop() cannot mask a dropped first stop().
  loop->stop();
  release_loop.store(true, std::memory_order_release);
  release_loop.notify_all();

  const auto start = std::chrono::steady_clock::now();
  runner.thread.join();
  CHECK(std::chrono::steady_clock::now() - start < 2s);
  CHECK(filler_ran.load(std::memory_order_acquire));
  CHECK_FALSE(loop->running());
  CHECK(loop->raw() == nullptr);
}

TEST_CASE("libuv Loop::stop before run() cleans up without hanging", "[ev]")
{
  auto loop = std::make_shared<llarp::uv::Loop>(64, 1);
  auto waker = loop->make_waker();
  loop->stop();
  CHECK_FALSE(loop->running());
  // Calling run() after pre-run stop() must exit immediately and close the loop.
  loop->run();
  CHECK(loop->raw() == nullptr);
  waker.reset();
  loop.reset();

  // Destroying a pre-stopped Loop without ever calling run() must also clean up cleanly.
  auto loop2 = std::make_shared<llarp::uv::Loop>(64, 1);
  loop2->stop();
  loop2.reset();
  SUCCEED();
}

TEST_CASE("libuv TCP loopback Send, RecvAll, ReadAlloc, and UV_EOF lifecycle", "[ev]")
{
  auto loop = std::make_shared<llarp::uv::Loop>(64, 1);
  LoopRunner runner{loop};

  constexpr size_t payload_size = 128 * 1024;
  std::vector<byte_t> expected(payload_size);
  for (size_t i = 0; i < payload_size; ++i)
    expected[i] = static_cast<byte_t>((i * 31u + 7u) & 0xffu);

  auto [acceptor, client, server] = run_on_loop(
      loop,
      [](llarp::EventLoop_ptr ev)
          -> llarp::runtime::Task<std::tuple<
              std::shared_ptr<llarp::TCPAcceptor>,
              std::shared_ptr<llarp::TCPConnection>,
              std::shared_ptr<llarp::TCPConnection>>> {
        auto& pool = ev->connection_pool();
        auto a = pool.CreateAcceptor();
        if (not a->Bind(llarp::SockAddr{"127.0.0.1:0"}))
          co_return {nullptr, nullptr, nullptr};
        const auto addr = a->LocalAddr();
        if (not addr)
          co_return {nullptr, nullptr, nullptr};
        auto [c, connect_ec] = co_await pool.Connect(*addr);
        auto [s, accept_ec] = co_await a->Accept();
        if (connect_ec or not c or accept_ec or not s or not s->Start())
          co_return {nullptr, nullptr, nullptr};
        co_return {std::move(a), std::move(c), std::move(s)};
      }(loop));
  REQUIRE(acceptor != nullptr);
  REQUIRE(client != nullptr);
  REQUIRE(server != nullptr);

  std::promise<void> recv_armed;
  auto recv_armed_fut = recv_armed.get_future();
  std::promise<std::pair<std::vector<byte_t>, size_t>> recv_done;
  auto recv_fut = recv_done.get_future();
  loop->spawn(
      [](llarp::EventLoop_ptr ev,
         std::shared_ptr<llarp::TCPConnection> conn,
         std::promise<void> ready,
         std::promise<std::pair<std::vector<byte_t>, size_t>> p) -> llarp::runtime::Task<void> {
        co_await ev->schedule();
        std::vector<byte_t> out;
        size_t max_chunk = 0;
        auto stream = conn->RecvAll();
        ready.set_value();
        while (auto chunk = co_await stream.next())
        {
          auto& [buf, ec] = *chunk;
          if (ec)
            break;
          if (buf)
          {
            max_chunk = std::max(max_chunk, buf->sz);
            out.insert(out.end(), buf->buf.get(), buf->buf.get() + buf->sz);
          }
        }
        p.set_value({std::move(out), max_chunk});
      }(loop, server, std::move(recv_armed), std::move(recv_done)));

  REQUIRE(recv_armed_fut.wait_for(2s) == std::future_status::ready);
  const auto send_ec = run_on_loop(
      loop,
      [](std::shared_ptr<llarp::TCPConnection> c,
         std::vector<byte_t> payload) -> llarp::runtime::Task<std::error_code> {
        const auto ec = co_await c->Send(payload);
        co_await c->Close();
        co_return ec;
      }(client, expected));
  CHECK_FALSE(send_ec);

  REQUIRE(recv_fut.wait_for(5s) == std::future_status::ready);
  const auto [received, max_chunk] = recv_fut.get();
  CHECK(max_chunk > 0);
  CHECK(max_chunk <= std::numeric_limits<uint16_t>::max());
  REQUIRE(received.size() == expected.size());
  CHECK(received == expected);

  run_on_loop(
      loop,
      [](std::shared_ptr<llarp::TCPConnection> s,
         std::shared_ptr<llarp::TCPAcceptor> a) -> llarp::runtime::Task<void> {
        co_await s->Close();
        a->Close();
      }(server, acceptor));
}

TEST_CASE(
    "libuv TCPAcceptor::Close wakes pending Accept cleanly and concurrent stop is safe", "[ev]")
{
  auto loop = std::make_shared<llarp::uv::Loop>(64, 1);
  LoopRunner runner{loop};

  auto acceptor = run_on_loop(
      loop,
      [](llarp::EventLoop_ptr ev) -> llarp::runtime::Task<std::shared_ptr<llarp::TCPAcceptor>> {
        auto a = ev->connection_pool().CreateAcceptor();
        if (not a->Bind(llarp::SockAddr{"127.0.0.1:0"}))
          co_return nullptr;
        co_return a;
      }(loop));
  REQUIRE(acceptor != nullptr);

  std::promise<void> armed;
  auto armed_fut = armed.get_future();
  std::promise<std::pair<bool, std::error_code>> pending_res;
  auto pending_fut = pending_res.get_future();
  loop->spawn(
      [](llarp::EventLoop_ptr ev,
         std::shared_ptr<llarp::TCPAcceptor> a,
         std::promise<void> ready,
         std::promise<std::pair<bool, std::error_code>> p) -> llarp::runtime::Task<void> {
        co_await ev->schedule();
        ready.set_value();
        auto [conn, ec] = co_await a->Accept();
        p.set_value({conn != nullptr, ec});
      }(loop, acceptor, std::move(armed), std::move(pending_res)));

  REQUIRE(armed_fut.wait_for(2s) == std::future_status::ready);
  run_on_loop(
      loop, [](std::shared_ptr<llarp::TCPAcceptor> a) -> llarp::runtime::Task<void> {
        a->Close();
        co_return;
      }(acceptor));

  REQUIRE(pending_fut.wait_for(2s) == std::future_status::ready);
  const auto [got_conn, pending_ec] = pending_fut.get();
  CHECK_FALSE(got_conn);
  CHECK(pending_ec == std::error_code{ESHUTDOWN, std::generic_category()});

  // A subsequent Accept() on the already-closed acceptor must immediately return ESHUTDOWN.
  auto [after_conn, after_ec] = run_on_loop(
      loop,
      [](std::shared_ptr<llarp::TCPAcceptor> a)
          -> llarp::runtime::Task<llarp::TCPAcceptor::AcceptResult> {
        co_return co_await a->Accept();
      }(acceptor));
  CHECK(after_conn == nullptr);
  CHECK(after_ec == std::error_code{ESHUTDOWN, std::generic_category()});

  // Concurrent incoming connects while Loop::stop() tears down the acceptor must not crash or leak.
  auto acceptor2 = run_on_loop(
      loop,
      [](llarp::EventLoop_ptr ev) -> llarp::runtime::Task<std::shared_ptr<llarp::TCPAcceptor>> {
        auto a = ev->connection_pool().CreateAcceptor();
        if (not a->Bind(llarp::SockAddr{"127.0.0.1:0"}))
          co_return nullptr;
        co_return a;
      }(loop));
  REQUIRE(acceptor2 != nullptr);
  const auto addr2 = acceptor2->LocalAddr();
  REQUIRE(addr2.has_value());

  for (int i = 0; i < 4; ++i)
  {
    loop->spawn([](llarp::EventLoop_ptr ev, llarp::SockAddr dst) -> llarp::runtime::Task<void> {
      co_await ev->schedule();
      if (not ev->inEventLoop() or not ev->running())
        co_return;
      auto [c, ec] = co_await ev->connection_pool().Connect(dst);
      (void)ec;
      if (c)
        co_await c->Close();
    }(loop, *addr2));
  }
  runner.stop();
  CHECK(loop->raw() == nullptr);
  CHECK(loop->tracked_handle_count() == 0);
}

TEST_CASE("libuv WaiterGuard prevents UAF when suspended Accept or UVTicker::Wait is destroyed",
          "[ev]")
{
  auto loop = std::make_shared<llarp::uv::Loop>(64, 1);
  LoopRunner runner{loop};

  const bool accept_ok = run_on_loop(
      loop, [](llarp::EventLoop_ptr ev) -> llarp::runtime::Task<bool> {
        auto& pool = ev->connection_pool();
        auto acceptor = pool.CreateAcceptor();
        if (not acceptor->Bind(llarp::SockAddr{"127.0.0.1:0"}))
          co_return false;
        const auto addr = acceptor->LocalAddr();
        if (not addr)
          co_return false;

        // Start Accept(), suspend inside AcceptAwaiter, then destroy the coroutine frame.
        {
          auto abandoned = acceptor->Accept();
          auto h = abandoned.release();
          h.resume();
          h.destroy();
        }

        // Subsequent connect + Accept() must not resume the destroyed coroutine frame.
        auto [client, connect_ec] = co_await pool.Connect(*addr);
        auto [server, accept_ec] = co_await acceptor->Accept();
        const bool ok = (not connect_ec and client != nullptr and not accept_ec and server != nullptr);
        if (client)
          co_await client->Close();
        if (server)
          co_await server->Close();
        acceptor->Close();
        co_return ok;
      }(loop));
  CHECK(accept_ok);

  auto [ticker, waker] = run_on_loop(
      loop,
      [](llarp::EventLoop_ptr ev)
          -> llarp::runtime::Task<std::pair<
              std::shared_ptr<llarp::EventLoopTicker>,
              std::shared_ptr<llarp::EventLoopWakeup>>> {
        co_return {ev->make_ticker(), ev->make_waker()};
      }(loop));

  // Suspend UVTicker::Wait() and destroy the coroutine frame before triggering an IO cycle.
  run_on_loop(
      loop, [](std::shared_ptr<llarp::EventLoopTicker> t) -> llarp::runtime::Task<void> {
        auto abandoned = t->Wait();
        auto h = abandoned.release();
        h.resume();
        h.destroy();
        co_return;
      }(ticker));

  // Trigger an IO cycle so uv_check_t calls UVTicker::Tick() with the cleared m_Waiter.
  waker->Trigger();
  std::promise<void> armed;
  auto armed_fut = armed.get_future();
  std::promise<bool> tick_res;
  auto tick_fut = tick_res.get_future();
  loop->spawn(
      [](llarp::EventLoop_ptr ev,
         std::shared_ptr<llarp::EventLoopTicker> t,
         std::promise<void> ready,
         std::promise<bool> p) -> llarp::runtime::Task<void> {
        co_await ev->schedule();
        ready.set_value();
        p.set_value(co_await t->Wait());
      }(loop, ticker, std::move(armed), std::move(tick_res)));
  REQUIRE(armed_fut.wait_for(2s) == std::future_status::ready);
  waker->Trigger();
  REQUIRE(tick_fut.wait_for(2s) == std::future_status::ready);
  CHECK(tick_fut.get());
}

#ifdef __linux__
namespace
{
  struct ScopedSendMMsgMock
  {
    llarp::detail::SendMMsgSyscallFn prev{nullptr};

    explicit ScopedSendMMsgMock(llarp::detail::SendMMsgSyscallFn fn) noexcept
        : prev{llarp::detail::inject_sendmmsg_mock(fn)}
    {}

    ~ScopedSendMMsgMock()
    {
      llarp::detail::inject_sendmmsg_mock(prev);
    }
  };

  struct ScopedRecvMMsgMock
  {
    llarp::detail::RecvMMsgSyscallFn prev{nullptr};

    explicit ScopedRecvMMsgMock(llarp::detail::RecvMMsgSyscallFn fn) noexcept
        : prev{llarp::detail::inject_recvmmsg_mock(fn)}
    {}

    ~ScopedRecvMMsgMock()
    {
      llarp::detail::inject_recvmmsg_mock(prev);
    }
  };
}  // namespace

TEST_CASE("libuv UDP TrySendMMsg batches datagrams and handles concurrent close", "[ev]")
{
  struct MockUDPPipe
  {
    std::mutex mtx;
    std::condition_variable cv;
    std::deque<std::vector<byte_t>> queue;
    bool closed{false};
    int receiver_fd{-1};
    sockaddr_in src_addr{};
  };

  static MockUDPPipe* active_pipe = nullptr;
  MockUDPPipe pipe_state;
  pipe_state.src_addr.sin_family = AF_INET;
  pipe_state.src_addr.sin_port = htons(1090);
  pipe_state.src_addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
  active_pipe = &pipe_state;

  ScopedSendMMsgMock send_guard{+[](int, struct mmsghdr* msgvec, unsigned int vlen, int) -> int {
    auto* p = active_pipe;
    if (not p)
    {
      errno = EBADF;
      return -1;
    }
    {
      std::scoped_lock lock{p->mtx};
      if (not p->closed)
      {
        for (unsigned int i = 0; i < vlen; ++i)
        {
          const auto& iov = msgvec[i].msg_hdr.msg_iov[0];
          const auto* base = static_cast<const byte_t*>(iov.iov_base);
          p->queue.emplace_back(base, base + iov.iov_len);
        }
      }
    }
    p->cv.notify_all();
    return static_cast<int>(vlen);
  }};

  ScopedRecvMMsgMock recv_guard{
      +[](int fd, struct mmsghdr* msgvec, unsigned int vlen, int, struct timespec*) -> int {
        auto* p = active_pipe;
        if (not p)
        {
          errno = EBADF;
          return -1;
        }
        std::unique_lock lock{p->mtx};
        p->cv.wait_for(lock, 20ms, [p, fd]() {
          return p->closed or (fd == p->receiver_fd and not p->queue.empty());
        });
        if (p->closed)
        {
          errno = EBADF;
          return -1;
        }
        if (fd != p->receiver_fd or p->queue.empty())
        {
          errno = EAGAIN;
          return -1;
        }
        unsigned int count = 0;
        while (count < vlen and not p->queue.empty())
        {
          auto pkt = std::move(p->queue.front());
          p->queue.pop_front();
          auto& hdr = msgvec[count].msg_hdr;
          const size_t copy_len = std::min(pkt.size(), hdr.msg_iov[0].iov_len);
          std::memcpy(hdr.msg_iov[0].iov_base, pkt.data(), copy_len);
          std::memcpy(hdr.msg_name, &p->src_addr, sizeof(p->src_addr));
          hdr.msg_namelen = sizeof(p->src_addr);
          msgvec[count].msg_len = static_cast<unsigned int>(copy_len);
          ++count;
        }
        return static_cast<int>(count);
      }};

  auto loop = std::make_shared<llarp::uv::Loop>(64, 1);
  LoopRunner runner{loop};

  auto [sender, receiver, dst] = run_on_loop(
      loop,
      [](llarp::EventLoop_ptr ev)
          -> llarp::runtime::Task<std::tuple<
              std::shared_ptr<llarp::UDPHandle>,
              std::shared_ptr<llarp::UDPHandle>,
              llarp::SockAddr>> {
        auto s = ev->make_udp();
        auto r = ev->make_udp();
        if (not s->listen(llarp::SockAddr{"127.0.0.1:0"})
            or not r->listen(llarp::SockAddr{"127.0.0.1:0"}))
          co_return {nullptr, nullptr, {}};
        const auto addr = r->LocalAddr();
        if (not addr)
          co_return {nullptr, nullptr, {}};
        co_return {std::move(s), std::move(r), *addr};
      }(loop));
  REQUIRE(sender != nullptr);
  REQUIRE(receiver != nullptr);
  {
    std::scoped_lock lock{pipe_state.mtx};
    pipe_state.receiver_fd = receiver->file_descriptor().value_or(-1);
  }
  REQUIRE(pipe_state.receiver_fd >= 0);

  constexpr size_t batch_count = 8;
  std::vector<std::vector<byte_t>> payloads(batch_count);
  std::vector<std::span<const byte_t>> spans;
  spans.reserve(batch_count);
  for (size_t i = 0; i < batch_count; ++i)
  {
    payloads[i].resize(64 + i * 16, static_cast<byte_t>(0x30u + i));
    spans.emplace_back(payloads[i]);
  }

  const auto res = sender->TrySendMMsg(dst, spans);
  REQUIRE(res.has_value());
  CHECK(res->sent == batch_count);
  CHECK(res->error == 0);

  // Collect all 8 datagrams via mocked recvmmsg -> receiver->recv().
  auto received = run_on_loop(
      loop,
      [](std::shared_ptr<llarp::UDPHandle> r,
         size_t expected) -> llarp::runtime::Task<std::vector<std::vector<byte_t>>> {
        std::vector<std::vector<byte_t>> got;
        while (got.size() < expected)
        {
          auto batch = co_await r->recv();
          if (batch.empty())
            break;
          for (auto& pkt : batch)
            got.emplace_back(pkt.buf.buf.get(), pkt.buf.buf.get() + pkt.buf.sz);
        }
        co_return got;
      }(receiver, batch_count));
  REQUIRE(received.size() == batch_count);
  for (size_t i = 0; i < batch_count; ++i)
    CHECK(received[i] == payloads[i]);

  // Stress concurrent TrySendMMsg from an off-loop thread while closing the sender.
  std::atomic<bool> stop_sending{false};
  std::thread flooder([&stop_sending, sender, dst, &spans]() {
    while (not stop_sending.load(std::memory_order_relaxed))
    {
      const auto r = sender->TrySendMMsg(dst, spans);
      if (not r.has_value())
        break;
    }
  });
  std::this_thread::sleep_for(5ms);
  run_on_loop(loop, [](std::shared_ptr<llarp::UDPHandle> s) -> llarp::runtime::Task<void> {
    s->close();
    co_return;
  }(sender));
  stop_sending.store(true, std::memory_order_relaxed);
  flooder.join();

  // After close, TrySendMMsg must return nullopt.
  CHECK_FALSE(sender->TrySendMMsg(dst, spans).has_value());

  {
    std::scoped_lock lock{pipe_state.mtx};
    pipe_state.closed = true;
  }
  pipe_state.cv.notify_all();

  run_on_loop(loop, [](std::shared_ptr<llarp::UDPHandle> r) -> llarp::runtime::Task<void> {
    r->close();
    co_return;
  }(receiver));
  runner.stop();
  active_pipe = nullptr;
}
#endif

TEST_CASE("libuv UDP IPv6 loopback sends and receives datagrams", "[ev]")
{
  auto loop = std::make_shared<llarp::uv::Loop>(64, 1);
  LoopRunner runner{loop};

  auto [sender, receiver, dst] = run_on_loop(
      loop,
      [](llarp::EventLoop_ptr ev)
          -> llarp::runtime::Task<std::tuple<
              std::shared_ptr<llarp::UDPHandle>,
              std::shared_ptr<llarp::UDPHandle>,
              llarp::SockAddr>> {
        auto s = ev->make_udp();
        auto r = ev->make_udp();
        if (not s->listen(llarp::SockAddr{"::1", llarp::huint16_t{0}})
            or not r->listen(llarp::SockAddr{"::1", llarp::huint16_t{0}}))
          co_return {nullptr, nullptr, {}};
        const auto addr = r->LocalAddr();
        if (not addr)
          co_return {nullptr, nullptr, {}};
        co_return {std::move(s), std::move(r), *addr};
      }(loop));
  if (not sender or not receiver)
  {
    WARN("IPv6 loopback unavailable in test environment; skipping IPv6 UDP check");
    return;
  }

  std::vector<byte_t> payload(256, byte_t{0xA5});
  const bool sent = run_on_loop(
      loop,
      [](std::shared_ptr<llarp::UDPHandle> s,
         llarp::SockAddr to,
         std::vector<byte_t> data) -> llarp::runtime::Task<bool> {
        co_return co_await s->send(to, data);
      }(sender, dst, payload));
  REQUIRE(sent);

  auto received = run_on_loop(
      loop,
      [](std::shared_ptr<llarp::UDPHandle> r) -> llarp::runtime::Task<std::vector<byte_t>> {
        auto batch = co_await r->recv();
        if (batch.empty())
          co_return {};
        const auto& pkt = batch.front();
        co_return std::vector<byte_t>{pkt.buf.buf.get(), pkt.buf.buf.get() + pkt.buf.sz};
      }(receiver));
  CHECK(received == payload);

  run_on_loop(
      loop,
      [](std::shared_ptr<llarp::UDPHandle> s,
         std::shared_ptr<llarp::UDPHandle> r) -> llarp::runtime::Task<void> {
        s->close();
        r->close();
        co_return;
      }(sender, receiver));
}

TEST_CASE("libuv TCP Bind conflict, Connect refusal, and Send after close return errors", "[ev]")
{
  auto loop = std::make_shared<llarp::uv::Loop>(64, 1);
  LoopRunner runner{loop};

  const auto [bind_conflict_rejected, connect_refused_ec, send_after_close_ec] = run_on_loop(
      loop,
      [](llarp::EventLoop_ptr ev)
          -> llarp::runtime::Task<std::tuple<bool, std::error_code, std::error_code>> {
        auto& pool = ev->connection_pool();
        auto a1 = pool.CreateAcceptor();
        if (not a1->Bind(llarp::SockAddr{"127.0.0.1:0"}))
          co_return {false, {}, {}};
        const auto bound_addr = a1->LocalAddr();
        if (not bound_addr)
          co_return {false, {}, {}};

        // Binding a second acceptor to the exact same address:port must fail.
        auto a2 = pool.CreateAcceptor();
        const bool conflict_rejected = not a2->Bind(*bound_addr);
        a2->Close();

        // Connect + accept a live pair, then close client and verify Send() returns error.
        auto [client, connect_ec] = co_await pool.Connect(*bound_addr);
        auto [server, accept_ec] = co_await a1->Accept();
        std::error_code post_close_ec{};
        if (not connect_ec and client and not accept_ec and server)
        {
          co_await client->Close();
          const std::array<byte_t, 4> bytes{byte_t{1}, byte_t{2}, byte_t{3}, byte_t{4}};
          post_close_ec = co_await client->Send(bytes);
          co_await server->Close();
        }

        // Close acceptor so port is no longer listening, then Connect must fail.
        a1->Close();
        auto [refused_conn, refused_ec] = co_await pool.Connect(*bound_addr);
        if (refused_conn)
          co_await refused_conn->Close();

        co_return {conflict_rejected, refused_ec, post_close_ec};
      }(loop));

  CHECK(bind_conflict_rejected);
  CHECK(static_cast<bool>(connect_refused_ec));
  CHECK(static_cast<bool>(send_after_close_ec));
}

TEST_CASE("libuv Poller wakes on pipe write-end close (EOF)", "[ev]")
{
  auto loop = std::make_shared<llarp::uv::Loop>(64, 1);
  LoopRunner runner{loop};

  std::array<int, 2> fds{-1, -1};
  REQUIRE(::pipe(fds.data()) == 0);

  auto poller = run_on_loop(
      loop,
      [](llarp::EventLoop_ptr ev,
         int read_fd) -> llarp::runtime::Task<std::shared_ptr<llarp::EventLoopPoller>> {
        co_return ev->add_poller(read_fd);
      }(loop, fds[0]));
  REQUIRE(poller != nullptr);

  std::promise<void> armed;
  auto armed_fut = armed.get_future();
  std::promise<bool> wake_res;
  auto wake_fut = wake_res.get_future();
  loop->spawn(
      [](llarp::EventLoop_ptr ev,
         std::shared_ptr<llarp::EventLoopPoller> p,
         std::promise<void> ready,
         std::promise<bool> done) -> llarp::runtime::Task<void> {
        co_await ev->schedule();
        ready.set_value();
        done.set_value(co_await p->Wait());
      }(loop, poller, std::move(armed), std::move(wake_res)));

  REQUIRE(armed_fut.wait_for(2s) == std::future_status::ready);
  ::close(fds[1]);
  fds[1] = -1;

  REQUIRE(wake_fut.wait_for(2s) == std::future_status::ready);
  CHECK(wake_fut.get());

  run_on_loop(loop, [](std::shared_ptr<llarp::EventLoopPoller> p) -> llarp::runtime::Task<void> {
    p->close();
    co_return;
  }(poller));
  ::close(fds[0]);
}

#ifdef __linux__
TEST_CASE(
    "mocked sendmmsg and recvmmsg exercise partial writes, EINTR, backpressure, errors, and direct "
    "recv",
    "[ev]")
{
  const llarp::SockAddr dst{"127.0.0.1:1090"};

  SECTION("Multi-chunk batch (>512) with partial writes and EINTR retry")
  {
    static size_t calls = 0;
    static size_t total_delivered = 0;
    static std::vector<unsigned int> seen_vlens;
    calls = 0;
    total_delivered = 0;
    seen_vlens.clear();

    ScopedSendMMsgMock guard{+[](int, struct mmsghdr*, unsigned int vlen, int) -> int {
      ++calls;
      seen_vlens.push_back(vlen);
      if (calls == 2)
      {
        errno = EINTR;
        return -1;
      }
      const unsigned int take = std::min<unsigned int>(vlen, 200);
      total_delivered += take;
      return static_cast<int>(take);
    }};

    constexpr size_t total = llarp::detail::udp_sendmmsg_batch_size + 88;
    std::vector<std::array<byte_t, 8>> storage(total);
    std::vector<std::span<const byte_t>> spans;
    spans.reserve(total);
    for (auto& buf : storage)
      spans.emplace_back(buf);

    const auto res = llarp::detail::udp_sendmmsg(42, dst, spans);
    CHECK(res.sent == total);
    CHECK_FALSE(res.would_block);
    CHECK_FALSE(res.error);
    CHECK(total_delivered == total);
    // Chunk 1 (512): 200, EINTR (312), 200, 112; Chunk 2 (88): 88.
    REQUIRE(seen_vlens == std::vector<unsigned int>{512, 312, 312, 112, 88});
  }

  SECTION("EAGAIN and ENOBUFS return partial sent count with would_block=true")
  {
    for (const int err : {EAGAIN, ENOBUFS})
    {
      static int target_err = 0;
      static int step = 0;
      target_err = err;
      step = 0;

      ScopedSendMMsgMock guard{+[](int, struct mmsghdr*, unsigned int, int) -> int {
        if (step++ == 0)
          return 3;
        errno = target_err;
        return -1;
      }};

      std::vector<std::array<byte_t, 8>> storage(8);
      std::vector<std::span<const byte_t>> spans;
      for (auto& buf : storage)
        spans.emplace_back(buf);

      const auto res = llarp::detail::udp_sendmmsg(42, dst, spans);
      CHECK(res.sent == 3);
      CHECK(res.would_block);
      CHECK_FALSE(res.error);
    }
  }

  SECTION("Hard error (EMSGSIZE) and zero return set error=true with partial sent count")
  {
    static int step = 0;
    step = 0;
    {
      ScopedSendMMsgMock guard{+[](int, struct mmsghdr*, unsigned int, int) -> int {
        if (step++ == 0)
          return 2;
        errno = EMSGSIZE;
        return -1;
      }};

      std::vector<std::array<byte_t, 8>> storage(5);
      std::vector<std::span<const byte_t>> spans;
      for (auto& buf : storage)
        spans.emplace_back(buf);

      const auto res = llarp::detail::udp_sendmmsg(42, dst, spans);
      CHECK(res.sent == 2);
      CHECK_FALSE(res.would_block);
      CHECK(res.error);
    }

    {
      ScopedSendMMsgMock guard{
          +[](int, struct mmsghdr*, unsigned int, int) -> int { return 0; }};
      std::array<byte_t, 8> pkt{};
      std::array<std::span<const byte_t>, 1> spans{pkt};
      const auto res = llarp::detail::udp_sendmmsg(42, dst, spans);
      CHECK(res.sent == 0);
      CHECK_FALSE(res.would_block);
      CHECK(res.error);
    }
  }

  SECTION("libuv UDPHandle flush defers on ENOBUFS backpressure and skips failing packet on EPERM")
  {
    auto loop = std::make_shared<llarp::uv::Loop>(64, 1);
    LoopRunner runner{loop};

    auto sender = run_on_loop(
        loop, [](llarp::EventLoop_ptr ev) -> llarp::runtime::Task<std::shared_ptr<llarp::UDPHandle>> {
          auto s = ev->make_udp();
          if (not s->listen(llarp::SockAddr{"127.0.0.1:0"}))
            co_return nullptr;
          co_return s;
        }(loop));
    REQUIRE(sender != nullptr);

    static std::atomic<int> mock_calls{0};
    static std::atomic<size_t> mock_accepted{0};
    mock_calls.store(0);
    mock_accepted.store(0);

    ScopedSendMMsgMock guard{+[](int, struct mmsghdr*, unsigned int vlen, int) -> int {
      const int c = mock_calls.fetch_add(1);
      if (c == 0)
      {
        // First flush hits transient ENOBUFS -> defers batch.
        errno = ENOBUFS;
        return -1;
      }
      if (c == 1)
      {
        // Second flush hits hard error on first packet -> skips only that packet.
        errno = EPERM;
        return -1;
      }
      mock_accepted.fetch_add(vlen);
      return static_cast<int>(vlen);
    }};

    const std::array<byte_t, 16> p1{};
    const std::array<byte_t, 16> p2{};
    const bool ok = run_on_loop(
        loop,
        [](std::shared_ptr<llarp::UDPHandle> s,
           llarp::SockAddr to,
           std::array<byte_t, 16> a,
           std::array<byte_t, 16> b) -> llarp::runtime::Task<bool> {
          const bool r1 = co_await s->send(to, a);
          const bool r2 = co_await s->send(to, b);
          co_return r1 and r2;
        }(sender, dst, p1, p2));
    CHECK(ok);

    // Wait briefly for the event loop flush + retry to drain.
    const auto deadline = std::chrono::steady_clock::now() + 2s;
    while (mock_calls.load() < 3 and std::chrono::steady_clock::now() < deadline)
      std::this_thread::sleep_for(5ms);

    CHECK(mock_calls.load() >= 2);
    CHECK(mock_accepted.load() >= 1);

    run_on_loop(loop, [](std::shared_ptr<llarp::UDPHandle> s) -> llarp::runtime::Task<void> {
      s->close();
      co_return;
    }(sender));
    runner.stop();
  }

  SECTION("UDPHandle::SendMMsg falls back to send() on would_block and fails fast on error")
  {
    struct StubUDPHandle final : public llarp::UDPHandle
    {
      bool send_result{true};
      std::vector<std::vector<byte_t>> fallback_sent;

      bool
      listen(const llarp::SockAddr&) override
      {
        return true;
      }

      llarp::runtime::Task<bool>
      send(const llarp::SockAddr&, std::span<const byte_t> buf) override
      {
        fallback_sent.emplace_back(buf.begin(), buf.end());
        co_return send_result;
      }

      llarp::runtime::Task<std::vector<llarp::UDPPacket>>
      recv() override
      {
        co_return {};
      }

      void
      close() override
      {}

      std::optional<int>
      file_descriptor() const override
      {
        return 42;
      }

      std::optional<llarp::SockAddr>
      LocalAddr() const override
      {
        return llarp::SockAddr{"127.0.0.1:1090"};
      }
    };

    llarp::runtime::Actor actor;
    StubUDPHandle udp;

    // Empty batch returns true without invoking sendmmsg or send().
    CHECK(llarp::test::run_on(
        actor, udp.SendMMsg(dst, std::span<const std::span<const byte_t>>{})));
    CHECK(udp.fallback_sent.empty());

    // Partial send (2 of 5) followed by EAGAIN falls back to send() for the remaining 3 packets.
    std::vector<std::vector<byte_t>> payloads(5);
    std::vector<std::span<const byte_t>> spans;
    for (size_t i = 0; i < payloads.size(); ++i)
    {
      payloads[i] = {static_cast<byte_t>(0x10u + i), static_cast<byte_t>(0x20u + i)};
      spans.emplace_back(payloads[i]);
    }

    static int step = 0;
    step = 0;
    {
      ScopedSendMMsgMock guard{+[](int, struct mmsghdr*, unsigned int, int) -> int {
        if (step++ == 0)
          return 2;
        errno = EAGAIN;
        return -1;
      }};

      CHECK(llarp::test::run_on(actor, udp.SendMMsg(dst, spans)));
      REQUIRE(udp.fallback_sent.size() == 3);
      CHECK(udp.fallback_sent[0] == payloads[2]);
      CHECK(udp.fallback_sent[1] == payloads[3]);
      CHECK(udp.fallback_sent[2] == payloads[4]);
    }

    // Hard error (EMSGSIZE) fails fast without invoking fallback send().
    udp.fallback_sent.clear();
    {
      ScopedSendMMsgMock guard{+[](int, struct mmsghdr*, unsigned int, int) -> int {
        errno = EMSGSIZE;
        return -1;
      }};
      CHECK_FALSE(llarp::test::run_on(actor, udp.SendMMsg(dst, spans)));
      CHECK(udp.fallback_sent.empty());
    }
  }

  SECTION("mocked recvmmsg retries EINTR/EAGAIN, skips zero-length packets, and feeds direct recv")
  {
    static std::atomic<int> recv_step{0};
    static std::atomic<bool> recv_stop{false};
    static sockaddr_in peer_addr{};
    recv_step.store(0);
    recv_stop.store(false);
    peer_addr.sin_family = AF_INET;
    peer_addr.sin_port = htons(2090);
    peer_addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);

    ScopedRecvMMsgMock recv_guard{
        +[](int, struct mmsghdr* msgvec, unsigned int vlen, int, struct timespec*) -> int {
          if (recv_stop.load(std::memory_order_acquire))
          {
            errno = EBADF;
            return -1;
          }
          const int s = recv_step.fetch_add(1);
          if (s == 0)
          {
            errno = EINTR;
            return -1;
          }
          if (s == 1)
          {
            errno = EAGAIN;
            return -1;
          }
          if (s == 2 and vlen >= 2)
          {
            // Slot 0: zero-length datagram (must be skipped).
            std::memcpy(msgvec[0].msg_hdr.msg_name, &peer_addr, sizeof(peer_addr));
            msgvec[0].msg_hdr.msg_namelen = sizeof(peer_addr);
            msgvec[0].msg_len = 0;

            // Slot 1: valid 4-byte datagram.
            const std::array<byte_t, 4> body{byte_t{0xDE}, byte_t{0xAD}, byte_t{0xBE}, byte_t{0xEF}};
            std::memcpy(msgvec[1].msg_hdr.msg_iov[0].iov_base, body.data(), body.size());
            std::memcpy(msgvec[1].msg_hdr.msg_name, &peer_addr, sizeof(peer_addr));
            msgvec[1].msg_hdr.msg_namelen = sizeof(peer_addr);
            msgvec[1].msg_len = static_cast<unsigned int>(body.size());
            return 2;
          }
          std::this_thread::sleep_for(5ms);
          errno = EAGAIN;
          return -1;
        }};

    auto loop = std::make_shared<llarp::uv::Loop>(64, 1);
    LoopRunner runner{loop};

    std::promise<llarp::UDPHandle::DirectRecvBatch_t> got_batch_prom;
    auto got_batch_fut = got_batch_prom.get_future();
    std::atomic<bool> delivered{false};

    auto udp = run_on_loop(
        loop,
        [&got_batch_prom, &delivered](llarp::EventLoop_ptr ev)
            -> llarp::runtime::Task<std::shared_ptr<llarp::UDPHandle>> {
          auto u = ev->make_udp();
          if (not u->set_direct_recv_callback(
                  [&got_batch_prom, &delivered](llarp::UDPHandle::DirectRecvBatch_t batch) {
                    if (not delivered.exchange(true))
                      got_batch_prom.set_value(std::move(batch));
                  }))
            co_return nullptr;
          if (not u->listen(llarp::SockAddr{"127.0.0.1:0"}))
            co_return nullptr;
          co_return u;
        }(loop));
    REQUIRE(udp != nullptr);

    REQUIRE(got_batch_fut.wait_for(2s) == std::future_status::ready);
    const auto batch = got_batch_fut.get();
    REQUIRE(batch.size() == 1);
    const auto& [from_addr, pkt] = batch[0];
    CHECK(from_addr.getPort() == 2090);
    CHECK(pkt == std::vector<byte_t>{byte_t{0xDE}, byte_t{0xAD}, byte_t{0xBE}, byte_t{0xEF}});

    recv_stop.store(true, std::memory_order_release);
    run_on_loop(loop, [](std::shared_ptr<llarp::UDPHandle> u) -> llarp::runtime::Task<void> {
      u->close();
      co_return;
    }(udp));
    runner.stop();
  }
}
#endif
#endif
