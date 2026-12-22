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
