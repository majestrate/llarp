#include <llarp/runtime/actor.hpp>
#include <llarp/runtime/broadcast.hpp>
#include <llarp/runtime/gather.hpp>
#include <llarp/runtime/single_flight.hpp>
#include <llarp/runtime/task.hpp>
#include <llarp/util/logging.hpp>
#include <actor_test_util.hpp>
#include <catch2/catch.hpp>
#include <spdlog/sinks/callback_sink.h>
#include <spdlog/spdlog.h>

#include <atomic>
#include <barrier>
#include <chrono>
#include <memory>
#include <mutex>
#include <stdexcept>
#include <string>
#include <thread>
#include <vector>

TEST_CASE("invoke throws when the actor was never started", "[actor]")
{
  llarp::runtime::Actor actor;
  REQUIRE_THROWS_AS(actor.invoke([] {}), llarp::runtime::ActorNotRunning);
}

TEST_CASE("invoke throws after the actor has stopped", "[actor]")
{
  llarp::runtime::Actor actor;
  actor.start("test-actor-stop");
  actor.stop();
  REQUIRE_THROWS_AS(actor.invoke([] {}), llarp::runtime::ActorNotRunning);
}

TEST_CASE("invoke hops onto the running actor thread", "[actor]")
{
  llarp::runtime::Actor actor;
  actor.start("test-actor-invoke");
  auto task = actor.invoke([&actor] { return actor.on_actor(); });
  REQUIRE(llarp::test::run_on(actor, std::move(task)));
  actor.stop();
}

TEST_CASE("make_ready_task and Task::ready avoid coroutine frame allocation", "[task]")
{
  llarp::runtime::Actor actor;

  auto ready_bool = llarp::runtime::make_ready_task(true);
  REQUIRE(ready_bool.await_ready());
  REQUIRE(not ready_bool.handle());
  const bool bool_result = llarp::test::run_on(actor, std::move(ready_bool));
  REQUIRE(bool_result);

  auto ready_void = llarp::runtime::make_ready_task();
  REQUIRE(ready_void.await_ready());
  REQUIRE(not ready_void.handle());
  llarp::test::run_on(actor, std::move(ready_void));

  // Move-only non-default-constructible type via Task::ready and move construction/assignment
  struct MoveOnly
  {
    int value;
    explicit MoveOnly(int v) : value{v}
    {}
    MoveOnly(MoveOnly&&) noexcept = default;
    MoveOnly&
    operator=(MoveOnly&&) noexcept = default;
    MoveOnly(const MoveOnly&) = delete;
    MoveOnly&
    operator=(const MoveOnly&) = delete;
  };

  auto t1 = llarp::runtime::Task<MoveOnly>::ready(42);
  REQUIRE(t1.await_ready());
  REQUIRE(not t1.handle());
  auto t2 = std::move(t1);
  REQUIRE(t2.await_ready());
  const int moved =
      llarp::test::run_on(actor, [](llarp::runtime::Task<MoveOnly> t) -> llarp::runtime::Task<int> {
        auto m = co_await std::move(t);
        co_return m.value;
      }(std::move(t2)));
  CHECK(moved == 42);

  // Explicit target type conversion (e.g. std::optional)
  auto empty_opt = llarp::runtime::make_ready_task<std::optional<int>>(std::nullopt);
  REQUIRE(empty_opt.await_ready());
  const auto opt_result = llarp::test::run_on(actor, std::move(empty_opt));
  REQUIRE(not opt_result.has_value());
}

template <typename T>
concept HasEnterScope = requires(T& a) { a.EnterScope(a); };

TEST_CASE("ActorScopeGuard and EnterScope are removed from Actor", "[actor]")
{
  static_assert(not HasEnterScope<llarp::runtime::Actor>);
  SUCCEED();
}

TEST_CASE("H2: concurrent Actor::stop() calls do not race on thread join", "[actor]")
{
  llarp::runtime::Actor actor;
  actor.start("test-concurrent-stop");

  std::atomic<int> completed{0};
  for (int i = 0; i < 16; ++i)
  {
    actor.dispatch([&completed]() { completed.fetch_add(1, std::memory_order_relaxed); });
  }
  llarp::test::wait_idle(actor);

  constexpr int num_stoppers = 8;
  std::barrier start_gate{num_stoppers};
  std::vector<std::thread> stoppers;
  stoppers.reserve(num_stoppers);
  for (int i = 0; i < num_stoppers; ++i)
  {
    stoppers.emplace_back([&actor, &start_gate]() {
      start_gate.arrive_and_wait();
      actor.stop();
    });
  }
  for (auto& t : stoppers)
    t.join();

  CHECK(not actor.running());
  CHECK(completed.load(std::memory_order_relaxed) == 16);
}

TEST_CASE("H2: self-stop delays Actor destruction until run() exits", "[actor]")
{
  using namespace std::chrono_literals;

  auto actor = std::make_unique<llarp::runtime::Actor>();
  actor->start("test-self-stop");

  auto stop_called = std::make_shared<std::atomic<bool>>(false);
  auto body_finished = std::make_shared<std::atomic<bool>>(false);
  auto* raw_actor = actor.get();

  raw_actor->dispatch([raw_actor, stop_called, body_finished]() {
    raw_actor->stop();
    stop_called->store(true, std::memory_order_release);
    stop_called->notify_all();
    std::this_thread::sleep_for(30ms);
    body_finished->store(true, std::memory_order_release);
  });

  stop_called->wait(false, std::memory_order_acquire);
  // ~Actor() must block until Actor::run() finishes unwinding after self-stop.
  actor.reset();
  CHECK(body_finished->load(std::memory_order_acquire));
}

TEST_CASE("H2: Actor::stop() drain loop catches coroutine exceptions", "[actor]")
{
  using namespace std::chrono_literals;

  struct ThrowingCoro
  {
    struct promise_type
    {
      ThrowingCoro
      get_return_object()
      {
        return ThrowingCoro{std::coroutine_handle<promise_type>::from_promise(*this)};
      }
      std::suspend_never
      initial_suspend() noexcept
      {
        return {};
      }
      std::suspend_always
      final_suspend() noexcept
      {
        return {};
      }
      void
      return_void() noexcept
      {}
      void
      unhandled_exception()
      {
        throw;
      }
    };

    std::coroutine_handle<promise_type> h{};

    ~ThrowingCoro()
    {
      if (h)
        h.destroy();
    }
  };

  llarp::runtime::Actor actor;
  actor.start("test-stop-drain-throw");

  std::atomic<bool> in_blocker{false};
  std::atomic<bool> release_blocker{false};
  actor.dispatch([&in_blocker, &release_blocker]() {
    in_blocker.store(true, std::memory_order_release);
    in_blocker.notify_all();
    release_blocker.wait(false, std::memory_order_acquire);
  });
  in_blocker.wait(false, std::memory_order_acquire);

  std::atomic<bool> threw{false};
  auto make_throwing = [&actor, &threw]() -> ThrowingCoro {
    co_await actor.defer();
    threw.store(true, std::memory_order_release);
    throw std::runtime_error{"actor-drain-exception"};
  };
  auto throwing = make_throwing();

  std::thread releaser([&release_blocker]() {
    std::this_thread::sleep_for(10ms);
    release_blocker.store(true, std::memory_order_release);
    release_blocker.notify_all();
  });

  REQUIRE_NOTHROW(actor.stop());
  releaser.join();
  CHECK(threw.load(std::memory_order_acquire));
  CHECK(not actor.running());
}

TEST_CASE("M23: awaiting an empty Task<T> throws logic_error", "[task]")
{
  llarp::runtime::Task<int> empty;
  REQUIRE(empty.await_ready());
  REQUIRE_THROWS_AS(empty.await_resume(), std::logic_error);

  llarp::runtime::Actor actor;
  REQUIRE_THROWS_AS(
      llarp::test::run_on(
          actor,
          []() -> llarp::runtime::Task<int> {
            llarp::runtime::Task<int> inner;
            co_return co_await std::move(inner);
          }()),
      std::logic_error);
}

TEST_CASE("M24: detached void task exception is logged before destruction", "[task]")
{
  using namespace std::chrono_literals;

  std::mutex log_mu;
  std::vector<std::string> errors;
  auto logger = spdlog::default_logger();
  const auto prev_level = logger->level();
  auto sink = std::make_shared<spdlog::sinks::callback_sink_mt>(
      [&log_mu, &errors](const spdlog::details::log_msg& msg) {
        if (msg.level >= spdlog::level::err)
        {
          std::scoped_lock lock{log_mu};
          errors.emplace_back(msg.payload.data(), msg.payload.size());
        }
      });

  struct SinkGuard
  {
    std::shared_ptr<spdlog::logger> log;
    spdlog::sink_ptr sink;
    spdlog::level::level_enum prev_level;
    ~SinkGuard()
    {
      auto& sinks = log->sinks();
      std::erase(sinks, sink);
      log->set_level(prev_level);
      llarp::log::set_log_level(llarp::log::Level::lvl_info);
    }
  } guard{logger, sink, prev_level};

  logger->sinks().push_back(sink);
  llarp::log::set_log_level(llarp::log::Level::lvl_error);

  llarp::runtime::Actor actor;
  actor.start("test-m24-log");
  actor.dispatch([]() -> llarp::runtime::Task<void> {
    throw std::runtime_error{"m24-detached-boom"};
    co_return;
  });

  const auto deadline = std::chrono::steady_clock::now() + 2s;
  while (actor.active_tasks() > 0 and std::chrono::steady_clock::now() < deadline)
    std::this_thread::sleep_for(5ms);
  actor.stop();

  CHECK(actor.active_tasks() == 0);
  bool found = false;
  {
    std::scoped_lock lock{log_mu};
    for (const auto& line : errors)
    {
      if (line.find("m24-detached-boom") != std::string::npos)
      {
        found = true;
        break;
      }
    }
  }
  CHECK(found);
}

TEST_CASE("Actor::stop() drains queued dispatch() tasks without logging ActorNotRunning", "[actor]")
{
  using namespace std::chrono_literals;

  std::mutex log_mu;
  std::vector<std::string> errors;
  auto logger = spdlog::default_logger();
  const auto prev_level = logger->level();
  auto sink = std::make_shared<spdlog::sinks::callback_sink_mt>(
      [&log_mu, &errors](const spdlog::details::log_msg& msg) {
        if (msg.level >= spdlog::level::err)
        {
          std::scoped_lock lock{log_mu};
          errors.emplace_back(msg.payload.data(), msg.payload.size());
        }
      });

  struct SinkGuard
  {
    std::shared_ptr<spdlog::logger> log;
    spdlog::sink_ptr sink;
    spdlog::level::level_enum prev_level;
    ~SinkGuard()
    {
      auto& sinks = log->sinks();
      std::erase(sinks, sink);
      log->set_level(prev_level);
      llarp::log::set_log_level(llarp::log::Level::lvl_info);
    }
  } guard{logger, sink, prev_level};

  logger->sinks().push_back(sink);
  llarp::log::set_log_level(llarp::log::Level::lvl_error);

  llarp::runtime::Actor actor;
  actor.start("test-drain");

  std::atomic<bool> in_blocker{false};
  std::atomic<bool> release_blocker{false};
  std::atomic<int> drained_ran{0};

  actor.dispatch([&in_blocker, &release_blocker]() {
    in_blocker.store(true, std::memory_order_release);
    in_blocker.notify_all();
    release_blocker.wait(false, std::memory_order_acquire);
  });
  in_blocker.wait(false, std::memory_order_acquire);

  // Queue both void and Task<void> dispatches behind the blocker so Actor::stop() drains them.
  for (int i = 0; i < 4; ++i)
  {
    actor.dispatch([&drained_ran]() { drained_ran.fetch_add(1, std::memory_order_relaxed); });
    actor.dispatch([&drained_ran]() -> llarp::runtime::Task<void> {
      drained_ran.fetch_add(1, std::memory_order_relaxed);
      co_return;
    });
  }

  std::thread releaser([&release_blocker]() {
    std::this_thread::sleep_for(10ms);
    release_blocker.store(true, std::memory_order_release);
    release_blocker.notify_all();
  });

  REQUIRE_NOTHROW(actor.stop());
  releaser.join();

  CHECK(not actor.running());
  CHECK(actor.active_tasks() == 0);
  CHECK(drained_ran.load(std::memory_order_relaxed) == 0);
  std::scoped_lock lock{log_mu};
  CHECK(errors.empty());
}

TEST_CASE("Actor::invoke supports resume_on actor and stopped actors", "[runtime][actor]")
{
  llarp::runtime::Actor caller;
  llarp::runtime::Actor target;
  caller.start("test-inv-caller");
  target.start("test-inv-target");

  std::promise<void> done;
  auto fut = done.get_future();

  bool ran_sync_on_target = false;
  bool resumed_sync_on_caller = false;
  bool ran_task_on_target = false;
  bool resumed_task_on_caller = false;
  int sync_val = 0;
  int task_val = 0;
  int void_ran = 0;
  bool resumed_void_on_caller = false;
  bool resumed_task_void_on_caller = false;

  caller.dispatch([&]() -> llarp::runtime::Task<void> {
    sync_val = co_await target.invoke(caller, [&]() {
      ran_sync_on_target = target.on_actor();
      return 21;
    });
    resumed_sync_on_caller = caller.on_actor();

    task_val = co_await target.invoke(caller, [&]() -> llarp::runtime::Task<int> {
      ran_task_on_target = target.on_actor();
      co_return 42;
    });
    resumed_task_on_caller = caller.on_actor();

    co_await target.invoke(caller, [&]() {
      if (target.on_actor())
        ++void_ran;
    });
    resumed_void_on_caller = caller.on_actor();

    co_await target.invoke(caller, [&]() -> llarp::runtime::Task<void> {
      if (target.on_actor())
        ++void_ran;
      co_return;
    });
    resumed_task_void_on_caller = caller.on_actor();

    done.set_value();
  });

  REQUIRE(fut.wait_for(5s) == std::future_status::ready);
  CHECK(sync_val == 21);
  CHECK(ran_sync_on_target);
  CHECK(resumed_sync_on_caller);
  CHECK(task_val == 42);
  CHECK(ran_task_on_target);
  CHECK(resumed_task_on_caller);
  CHECK(void_ran == 2);
  CHECK(resumed_void_on_caller);
  CHECK(resumed_task_void_on_caller);

  target.stop();

  CHECK_THROWS_AS(target.invoke([&]() { return 123; }), llarp::runtime::ActorNotRunning);
  CHECK_THROWS_AS(target.invoke(caller, [&]() { return 123; }), llarp::runtime::ActorNotRunning);
  CHECK_THROWS_AS(caller.invoke(target, [&]() { return 123; }), llarp::runtime::ActorNotRunning);

  caller.stop();
}

TEST_CASE("Actor::invoke hops back to resume_on when fn throws", "[runtime][actor]")
{
  llarp::runtime::Actor caller;
  llarp::runtime::Actor target;
  caller.start("test-inv-ex-caller");
  target.start("test-inv-ex-target");

  std::promise<void> done;
  auto fut = done.get_future();

  bool sync_void_catch_on_caller = false;
  bool sync_val_catch_on_caller = false;
  bool task_void_catch_on_caller = false;
  bool task_val_catch_on_caller = false;

  caller.dispatch([&]() -> llarp::runtime::Task<void> {
    try
    {
      co_await target.invoke(caller, []() -> void { throw std::runtime_error{"sync-void"}; });
    }
    catch (const std::runtime_error&)
    {
      sync_void_catch_on_caller = caller.on_actor();
    }

    try
    {
      (void)co_await target.invoke(caller, []() -> int { throw std::runtime_error{"sync-val"}; });
    }
    catch (const std::runtime_error&)
    {
      sync_val_catch_on_caller = caller.on_actor();
    }

    try
    {
      co_await target.invoke(caller, []() -> llarp::runtime::Task<void> {
        throw std::runtime_error{"task-void"};
        co_return;
      });
    }
    catch (const std::runtime_error&)
    {
      task_void_catch_on_caller = caller.on_actor();
    }

    try
    {
      (void)co_await target.invoke(caller, []() -> llarp::runtime::Task<int> {
        throw std::runtime_error{"task-val"};
        co_return 0;
      });
    }
    catch (const std::runtime_error&)
    {
      task_val_catch_on_caller = caller.on_actor();
    }

    done.set_value();
  });

  REQUIRE(fut.wait_for(5s) == std::future_status::ready);
  CHECK(sync_void_catch_on_caller);
  CHECK(sync_val_catch_on_caller);
  CHECK(task_void_catch_on_caller);
  CHECK(task_val_catch_on_caller);

  target.stop();
  caller.stop();
}

TEST_CASE("invoke does not throw non-ActorNotRunning during concurrent stop", "[runtime][actor]")
{
  for (int iter = 0; iter < 50; ++iter)
  {
    llarp::runtime::Actor caller;
    llarp::runtime::Actor target;
    caller.start("test-trysched-caller");
    target.start("test-trysched-target");

    std::atomic<bool> threw_unexpected{false};
    std::promise<void> done;
    auto fut = done.get_future();

    caller.dispatch([&]() -> llarp::runtime::Task<void> {
      try
      {
        for (int i = 0; i < 64; ++i)
        {
          co_await target.invoke(caller, []() {});
        }
      }
      catch (const llarp::runtime::ActorNotRunning&)
      {
        done.set_value();
        co_return;
      }
      catch (...)
      {
        threw_unexpected.store(true, std::memory_order_release);
      }
      done.set_value();
    });

    target.stop();
    REQUIRE(fut.wait_for(5s) == std::future_status::ready);
    CHECK(not threw_unexpected.load(std::memory_order_acquire));
    caller.stop();
  }
}

TEST_CASE("gather completes without hanging when actor stops while draining", "[runtime][gather]")
{
  llarp::runtime::Actor worker;
  llarp::runtime::Actor driver;
  worker.start("test-gather-worker");
  driver.start("test-gather-driver");

  std::atomic<bool> in_blocker{false};
  std::atomic<bool> release_blocker{false};
  worker.dispatch([&in_blocker, &release_blocker]() {
    in_blocker.store(true, std::memory_order_release);
    in_blocker.notify_all();
    release_blocker.wait(false, std::memory_order_acquire);
  });
  in_blocker.wait(false, std::memory_order_acquire);

  std::promise<void> gather_done;
  auto gather_fut = gather_done.get_future();
  std::atomic<bool> started_gather{false};

  driver.dispatch([&]() -> llarp::runtime::Task<void> {
    std::vector<llarp::runtime::Task<int>> tasks;
    for (int i = 0; i < 8; ++i)
    {
      tasks.push_back([i]() -> llarp::runtime::Task<int> { co_return i + 1; }());
    }
    started_gather.store(true, std::memory_order_release);
    started_gather.notify_all();
    (void)co_await llarp::runtime::gather(worker, std::move(tasks));
    gather_done.set_value();
  });

  started_gather.wait(false, std::memory_order_acquire);
  // Give driver a brief moment to enqueue gather tasks behind the blocker on worker.
  std::this_thread::sleep_for(10ms);

  std::thread releaser([&release_blocker]() {
    std::this_thread::sleep_for(10ms);
    release_blocker.store(true, std::memory_order_release);
    release_blocker.notify_all();
  });

  worker.stop();
  releaser.join();

  REQUIRE(gather_fut.wait_for(5s) == std::future_status::ready);
  driver.stop();
}

TEST_CASE("gather rethrows task exceptions on the receiving actor", "[runtime][gather]")
{
  llarp::runtime::Actor actor;
  actor.start("test-gather-throw");

  std::promise<void> done;
  auto fut = done.get_future();
  bool void_caught_on_actor = false;
  bool sized_caught_on_actor = false;
  bool unsized_caught_on_actor = false;

  actor.dispatch([&]() -> llarp::runtime::Task<void> {
    // 1. void tasks
    try
    {
      std::vector<llarp::runtime::Task<void>> tasks;
      tasks.push_back([]() -> llarp::runtime::Task<void> { co_return; }());
      tasks.push_back([]() -> llarp::runtime::Task<void> {
        throw std::runtime_error{"void-boom"};
        co_return;
      }());
      co_await llarp::runtime::gather(actor, std::move(tasks));
    }
    catch (const std::runtime_error&)
    {
      void_caught_on_actor = actor.on_actor();
    }

    // 2. sized non-void tasks
    try
    {
      std::vector<llarp::runtime::Task<int>> tasks;
      tasks.push_back([]() -> llarp::runtime::Task<int> { co_return 1; }());
      tasks.push_back([]() -> llarp::runtime::Task<int> {
        throw std::runtime_error{"sized-boom"};
        co_return 2;
      }());
      (void)co_await llarp::runtime::gather(actor, std::move(tasks));
    }
    catch (const std::runtime_error&)
    {
      sized_caught_on_actor = actor.on_actor();
    }

    // 3. unsized non-void tasks (filter_view is not a sized_range)
    try
    {
      std::vector<int> inputs{1, 2};
      auto range = inputs | std::views::filter([](int) { return true; })
          | std::views::transform([](int v) -> llarp::runtime::Task<int> {
                     if (v == 2)
                       throw std::runtime_error{"unsized-boom"};
                     co_return v;
                   });
      (void)co_await llarp::runtime::gather(actor, std::move(range));
    }
    catch (const std::runtime_error&)
    {
      unsized_caught_on_actor = actor.on_actor();
    }

    done.set_value();
  });

  REQUIRE(fut.wait_for(5s) == std::future_status::ready);
  CHECK(void_caught_on_actor);
  CHECK(sized_caught_on_actor);
  CHECK(unsized_caught_on_actor);

  actor.stop();
}

TEST_CASE("SingleFlight::wait cleans up pending resolver if on_first throws", "[runtime][single_flight]")
{
  llarp::runtime::Actor actor;
  actor.start("test-sf-throw");

  llarp::runtime::SingleFlight<int, int> sf;
  std::promise<void> done;
  auto fut = done.get_future();
  bool caught = false;

  actor.dispatch([&]() -> llarp::runtime::Task<void> {
    try
    {
      (void)co_await sf.wait(
          42, []() { throw std::runtime_error{"start failed"}; }, -1);
    }
    catch (const std::runtime_error&)
    {
      caught = true;
    }
    done.set_value();
  });

  REQUIRE(fut.wait_for(5s) == std::future_status::ready);
  CHECK(caught);
  CHECK(not sf.contains(42));
  // Resolving after the failed start must not dereference any dangling resolver.
  REQUIRE_NOTHROW(sf.resolve(42, 99));
  REQUIRE_NOTHROW(sf.resolve_all(100));

  actor.stop();
}

TEST_CASE(
    "broadcast(actor, ...) wakes waiters even when actor stops and drains queue",
    "[runtime][broadcast]")
{
  llarp::runtime::Actor actor;
  llarp::runtime::Actor driver;
  actor.start("test-bcast-drain");
  driver.start("test-bcast-drv");

  std::vector<llarp::runtime::Resolver<int>*> waiters;
  std::atomic<int> sum{0};
  std::atomic<int> resumed{0};

  for (int i = 0; i < 3; ++i)
  {
    driver.dispatch([&waiters, &sum, &resumed]() -> llarp::runtime::Task<void> {
      const int v = co_await llarp::runtime::Waiter<int>{.resolvers = waiters};
      sum.fetch_add(v, std::memory_order_relaxed);
      resumed.fetch_add(1, std::memory_order_release);
      resumed.notify_all();
    });
  }
  llarp::test::wait_idle(driver);
  REQUIRE(waiters.size() == 3);

  // Hold actor so broadcast's dispatched Resolve tasks sit in m_Queue when actor.stop() drains.
  std::atomic<bool> inBlocker{false};
  std::atomic<bool> releaseBlocker{false};
  actor.dispatch([&inBlocker, &releaseBlocker]() {
    inBlocker.store(true, std::memory_order_release);
    inBlocker.notify_all();
    releaseBlocker.wait(false, std::memory_order_acquire);
  });
  inBlocker.wait(false, std::memory_order_acquire);

  llarp::runtime::broadcast(actor, waiters, 77);

  std::thread releaser([&releaseBlocker]() {
    std::this_thread::sleep_for(10ms);
    releaseBlocker.store(true, std::memory_order_release);
    releaseBlocker.notify_all();
  });

  actor.stop();
  releaser.join();

  CHECK(resumed.load(std::memory_order_acquire) == 3);
  CHECK(sum.load(std::memory_order_relaxed) == 231);
  driver.stop();
}

TEST_CASE("Actor::dispatch_once coalesces and handles stopped actors", "[runtime][actor]")
{
  llarp::runtime::Actor actor;
  std::atomic<bool> scheduled{false};
  std::atomic<int> runs{0};

  // Stopped actor: returns false and leaves flag false.
  CHECK_FALSE(actor.dispatch_once(scheduled, [&runs]() -> llarp::runtime::Task<void> {
    runs.fetch_add(1, std::memory_order_relaxed);
    co_return;
  }));
  CHECK_FALSE(scheduled.load(std::memory_order_acquire));
  CHECK(runs.load(std::memory_order_relaxed) == 0);

  actor.start("test-disp-once");
  std::atomic<bool> inTask{false};
  std::atomic<bool> releaseTask{false};

  CHECK(actor.dispatch_once(
      scheduled, [&runs, &inTask, &releaseTask, &scheduled]() -> llarp::runtime::Task<void> {
        runs.fetch_add(1, std::memory_order_relaxed);
        inTask.store(true, std::memory_order_release);
        inTask.notify_all();
        releaseTask.wait(false, std::memory_order_acquire);
        scheduled.store(false, std::memory_order_release);
        co_return;
      }));
  inTask.wait(false, std::memory_order_acquire);

  // Second call while flag is true coalesces and returns false.
  CHECK_FALSE(actor.dispatch_once(scheduled, [&runs]() -> llarp::runtime::Task<void> {
    runs.fetch_add(1, std::memory_order_relaxed);
    co_return;
  }));

  releaseTask.store(true, std::memory_order_release);
  releaseTask.notify_all();
  llarp::test::wait_idle(actor);

  CHECK(runs.load(std::memory_order_relaxed) == 1);
  CHECK_FALSE(scheduled.load(std::memory_order_acquire));
  actor.stop();
}
