#include <llarp/runtime/actor.hpp>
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

TEST_CASE("schedule throws when the actor was never started", "[actor]")
{
  llarp::runtime::Actor actor;
  auto task = [](llarp::runtime::Actor& a) -> llarp::runtime::Task<void> {
    co_await a.schedule();
  }(actor);
  auto h = task.release();
  h.resume();
  REQUIRE_THROWS_AS(h.promise().rethrow_if_needed(), llarp::runtime::ActorNotRunning);
  h.destroy();
}

TEST_CASE("schedule throws after the actor has stopped", "[actor]")
{
  llarp::runtime::Actor actor;
  actor.start("test-actor-stop");
  actor.stop();
  auto task = [](llarp::runtime::Actor& a) -> llarp::runtime::Task<void> {
    co_await a.schedule();
  }(actor);
  auto h = task.release();
  h.resume();
  REQUIRE_THROWS_AS(h.promise().rethrow_if_needed(), llarp::runtime::ActorNotRunning);
  h.destroy();
}

TEST_CASE("schedule hops onto the running actor thread", "[actor]")
{
  llarp::runtime::Actor actor;
  auto task = [](llarp::runtime::Actor& a) -> llarp::runtime::Task<bool> {
    if (not co_await a.schedule())
      co_return false;
    co_return a.on_actor();
  }(actor);
  REQUIRE(llarp::test::run_on(actor, std::move(task)));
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
      std::suspend_always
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

  auto make_throwing = []() -> ThrowingCoro {
    throw std::runtime_error{"actor-drain-exception"};
    co_return;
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

  auto throwing = make_throwing();
  actor.try_post(throwing.h);

  std::thread releaser([&release_blocker]() {
    std::this_thread::sleep_for(10ms);
    release_blocker.store(true, std::memory_order_release);
    release_blocker.notify_all();
  });

  REQUIRE_NOTHROW(actor.stop());
  releaser.join();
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
