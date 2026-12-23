#include <llarp/runtime/actor.hpp>
#include <llarp/runtime/task.hpp>
#include <actor_test_util.hpp>
#include <catch2/catch.hpp>

#include <stdexcept>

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
  const int moved = llarp::test::run_on(
      actor, [](llarp::runtime::Task<MoveOnly> t) -> llarp::runtime::Task<int> {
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
