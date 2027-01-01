#include <llarp/service/endpoint_crypto.hpp>

#include <llarp/ev/ev.hpp>
#include <llarp/runtime/actor.hpp>
#include <actor_test_util.hpp>
#include <catch2/catch.hpp>

#include <atomic>
#include <chrono>
#include <future>
#include <memory>
#include <thread>
#include <vector>

using namespace std::chrono_literals;

namespace
{
  struct LoopGuard
  {
    llarp::EventLoop_ptr loop;
    std::thread thread;

    LoopGuard() : loop{llarp::EventLoop::create(1, 1024)}, thread{[l = loop]() { l->run(); }}
    {}

    ~LoopGuard()
    {
      loop->stop();
      if (thread.joinable())
        thread.join();
    }
  };
}  // namespace

TEST_CASE("CryptoPipeline::RetryRecvAfter preserves getLoop across chained retries", "[service][crypto]")
{
  LoopGuard ev;
  llarp::runtime::Actor actor;
  actor.start("test-crypto-recv");

  auto pipe = std::make_shared<llarp::service::CryptoPipeline>();

  llarp::service::ConvoTag tag1{};
  tag1.Fill(1);
  llarp::service::ConvoTag tag2{};
  tag2.Fill(2);

  std::promise<void> allDelivered;
  auto allDeliveredFuture = allDelivered.get_future();
  std::atomic<int> deliveredCount{0};
  std::vector<llarp::PathID_t> deliveredPaths;

  llarp::service::CryptoPipeline::RecvCallback deliver =
      [&deliveredPaths, &deliveredCount, &allDelivered](llarp::service::OrderedRecvBatch&& batch) {
        deliveredPaths.push_back(batch.pathid);
        if (deliveredCount.fetch_add(1, std::memory_order_acq_rel) + 1 == 2)
          allDelivered.set_value();
      };

  // Allocate two tickets on tag1 and complete only the second so a reorder gap arms RetryRecvAfter.
  const auto t1Second = llarp::test::run_fn(actor, [pipe, &tag1]() {
    (void)pipe->AllocateRecvTicket(tag1);
    return pipe->AllocateRecvTicket(tag1);
  });

  llarp::PathID_t pid1{};
  pid1.Fill(0x11);
  pipe->EnqueueRecv(
      tag1,
      t1Second,
      llarp::service::OrderedRecvBatch{.fromPath = nullptr, .pathid = pid1, .msgs = {}},
      [pipe, &actor, loop = ev.loop, deliver]() {
        pipe->TriggerRecvFlush(
            actor, pipe, [loop]() { return loop; }, deliver);
      });
  llarp::test::wait_idle(actor);

  // Create a second staggered gap on tag2 so that when tag1's RetryRecvAfter wakes up and expires
  // tag1's gap, tag2 still has a remaining deadline and FlushRecv re-invokes getLoop().
  std::this_thread::sleep_for(60ms);
  const auto t2Second = llarp::test::run_fn(actor, [pipe, &tag2]() {
    (void)pipe->AllocateRecvTicket(tag2);
    return pipe->AllocateRecvTicket(tag2);
  });

  llarp::PathID_t pid2{};
  pid2.Fill(0x22);
  pipe->EnqueueRecv(
      tag2,
      t2Second,
      llarp::service::OrderedRecvBatch{.fromPath = nullptr, .pathid = pid2, .msgs = {}},
      [pipe, &actor, loop = ev.loop, deliver]() {
        pipe->TriggerRecvFlush(
            actor, pipe, [loop]() { return loop; }, deliver);
      });

  REQUIRE(allDeliveredFuture.wait_for(5s) == std::future_status::ready);
  llarp::test::wait_idle(actor);

  REQUIRE(deliveredPaths.size() == 2);
  CHECK(deliveredPaths[0] == pid1);
  CHECK(deliveredPaths[1] == pid2);

  actor.stop();
}

TEST_CASE("CryptoPipeline::RetrySendAfter preserves getLoop across chained retries", "[service][crypto]")
{
  LoopGuard ev;
  llarp::runtime::Actor actor;
  actor.start("test-crypto-send");

  auto pipe = std::make_shared<llarp::service::CryptoPipeline>();

  llarp::service::ConvoTag tag1{};
  tag1.Fill(3);
  llarp::service::ConvoTag tag2{};
  tag2.Fill(4);

  std::promise<void> allDelivered;
  auto allDeliveredFuture = allDelivered.get_future();
  std::atomic<int> deliveredCount{0};
  std::vector<llarp::service::ConvoTag> deliveredTags;

  llarp::service::CryptoPipeline::SendCallback deliver =
      [&deliveredTags, &deliveredCount, &allDelivered](
          llarp::service::EncodedSendBatch&& batch) {
        deliveredTags.push_back(batch.tag);
        if (deliveredCount.fetch_add(1, std::memory_order_acq_rel) + 1 == 2)
          allDelivered.set_value();
      };

  const auto s1Second = llarp::test::run_fn(actor, [pipe, &tag1]() {
    (void)pipe->AllocateSendTicket(tag1, false);
    return pipe->AllocateSendTicket(tag1, false);
  });

  pipe->CompleteSend(
      tag1,
      s1Second,
      llarp::service::EncodedSendBatch{.tag = tag1, .events = {}},
      false,
      [pipe, &actor, loop = ev.loop, deliver]() {
        pipe->TriggerSendFlush(
            actor, pipe, [loop]() { return loop; }, deliver, {});
      });
  llarp::test::wait_idle(actor);

  std::this_thread::sleep_for(60ms);
  const auto s2Second = llarp::test::run_fn(actor, [pipe, &tag2]() {
    (void)pipe->AllocateSendTicket(tag2, false);
    return pipe->AllocateSendTicket(tag2, false);
  });

  pipe->CompleteSend(
      tag2,
      s2Second,
      llarp::service::EncodedSendBatch{.tag = tag2, .events = {}},
      false,
      [pipe, &actor, loop = ev.loop, deliver]() {
        pipe->TriggerSendFlush(
            actor, pipe, [loop]() { return loop; }, deliver, {});
      });

  REQUIRE(allDeliveredFuture.wait_for(5s) == std::future_status::ready);
  llarp::test::wait_idle(actor);

  REQUIRE(deliveredTags.size() == 2);
  CHECK(deliveredTags[0] == tag1);
  CHECK(deliveredTags[1] == tag2);

  actor.stop();
}
