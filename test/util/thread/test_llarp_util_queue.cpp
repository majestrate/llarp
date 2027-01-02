#include <llarp/util/thread/ordered_completion_queue.hpp>
#include <llarp/util/thread/queue.hpp>
#include <llarp/util/thread/threading.hpp>
#include <llarp/util/thread/barrier.hpp>

#include <array>
#include <condition_variable>
#include <functional>
#include <queue>
#include <thread>

#include <catch2/catch.hpp>

using namespace llarp;
using namespace llarp::thread;

using namespace std::literals;

using LockGuard = std::unique_lock<std::mutex>;

class Element
{
 private:
  double data;
  bool shouldStop;

 public:
  Element(double d, bool _stop = false) : data(d), shouldStop(_stop)
  {}

  double
  val() const
  {
    return data;
  }

  bool
  stop() const
  {
    return shouldStop;
  }
};

bool
operator==(const Element& lhs, const Element& rhs)
{
  return lhs.val() == rhs.val();
}

using ObjQueue = Queue<Element>;

class Args
{
 public:
  std::condition_variable startCond;
  std::condition_variable runCond;
  std::mutex mutex;
  std::condition_variable cv;

  ObjQueue queue;

  // Use volatile over atomic int in order to verify the thread safety.
  // If we used atomics here, we would introduce new potential synchronisation
  // points.
  volatile size_t iterations;
  volatile size_t count;
  volatile size_t startSignal;
  volatile size_t runSignal;
  volatile size_t endSignal;

  Args(size_t _iterations, size_t size = 20 * 1000)
      : queue(size), iterations(_iterations), count(0), startSignal(0), runSignal(0), endSignal(0)
  {}

  bool
  signal() const
  {
    return !!runSignal;
  }
};

void
popFrontTester(Args& args)
{
  {
    LockGuard lock(args.mutex);
    args.count = args.count + 1;
    args.cv.wait(lock, [&] { return args.signal(); });
  }

  for (;;)
  {
    Element e = args.queue.popFront();
    if (e.stop())
    {
      break;
    }
  }
}

void
pushBackTester(Args& args)
{
  {
    LockGuard lock(args.mutex);
    args.count = args.count + 1;
    args.cv.wait(lock, [&] { return args.signal(); });
  }

  for (size_t i = 0; i < args.iterations; ++i)
  {
    Element e{static_cast<double>(i)};
    args.queue.pushBack(e);
  }

  args.queue.pushBack(Element{0, true});
}

void
abaThread(char* firstValue, char* lastValue, Queue<char*>& queue, util::Barrier& barrier)
{
  barrier.Block();

  for (char* val = firstValue; val <= lastValue; ++val)
  {
    queue.pushBack(val);
  }
}

struct Exception : public std::exception
{};

struct ExceptionTester
{
  static std::atomic<std::thread::id> throwFrom;

  void
  test()
  {
    if (throwFrom != std::thread::id() && std::this_thread::get_id() == throwFrom)
    {
      throw Exception();
    }
  }

  ExceptionTester()
  {}

  ExceptionTester(const ExceptionTester&)
  {
    test();
  }

  ExceptionTester&
  operator=(const ExceptionTester&)
  {
    test();
    return *this;
  }
};

std::atomic<std::thread::id> ExceptionTester::throwFrom = {std::thread::id()};

void
sleepNWait(std::chrono::microseconds microseconds, util::Barrier& barrier)
{
  std::this_thread::sleep_for(microseconds);
  barrier.Block();
}

void
exceptionProducer(
    Queue<ExceptionTester>& queue, util::Semaphore& semaphore, std::atomic_size_t& caught)
{
  static constexpr size_t iterations = 3;

  for (size_t i = 0; i < iterations; ++i)
  {
    try
    {
      queue.pushBack(ExceptionTester());
    }
    catch (const Exception&)
    {
      ++caught;
    }

    semaphore.notify();
  }
}

struct MoveTester
{
  bool moved;
  size_t& moveCounter;
  size_t value;

  explicit MoveTester(size_t& counter, size_t val) : moved(false), moveCounter(counter), value(val)
  {}

  explicit MoveTester(const MoveTester& rhs) = delete;

  MoveTester&
  operator=(const MoveTester& rhs) = delete;

  MoveTester(MoveTester&& rhs) : moved(false), moveCounter(rhs.moveCounter), value(rhs.value)
  {
    rhs.moved = true;
    moveCounter++;
  }

  MoveTester&
  operator=(MoveTester&& rhs)
  {
    value = rhs.value;
    rhs.moved = true;
    moveCounter = rhs.moveCounter;

    moveCounter++;

    return *this;
  }
};

TEST_CASE("single")
{
  ObjQueue queue(1u);

  REQUIRE(0u == queue.size());
  REQUIRE(1u == queue.capacity());
}

TEST_CASE("breathing")
{
  static constexpr size_t DEFAULT_CAP = 10 * 1000;

  ObjQueue queue(DEFAULT_CAP);

  REQUIRE(0u == queue.size());
  REQUIRE(DEFAULT_CAP == queue.capacity());

  Element e1(1.0);
  Element e2(2.0);
  Element e3(3.0);

  queue.pushBack(e1);
  queue.pushBack(e2);
  queue.pushBack(e3);

  Element p1 = queue.popFront();
  Element p2 = queue.popFront();
  Element p3 = queue.popFront();

  REQUIRE(e1 == p1);
  REQUIRE(e2 == p2);
  REQUIRE(e3 == p3);
}

TEST_CASE("Single producer many consumer")
{
  static constexpr size_t iterations = 100 * 1000;
  static constexpr size_t numThreads = 5;

  std::array<std::thread, numThreads> threads;

  Args args{iterations};

  {
    LockGuard lock(args.mutex);

    for (size_t i = 0; i < threads.size(); ++i)
    {
      threads[i] = std::thread(std::bind(&popFrontTester, std::ref(args)));
      args.cv.wait(lock, [&] { return args.count != i + 1; });
    }

    args.runSignal = args.runSignal + 1;
  }

  for (size_t i = 0; i < iterations; ++i)
  {
    Element e{static_cast<double>(i)};
    args.queue.pushBack(e);
  }

  for (size_t i = 0; i < numThreads; ++i)
  {
    Element e{0.0, true};
    args.queue.pushBack(e);
  }

  for (size_t i = 0; i < numThreads; ++i)
  {
    threads[i].join();
  }

  REQUIRE(0u == args.queue.size());
}

TEST_CASE("Many producer many consumer")
{
  static constexpr size_t iterations = 100 * 1000;
  static constexpr size_t numThreads = 5;

  std::array<std::thread, numThreads * 2> threads;

  Args args{iterations};

  {
    LockGuard lock(args.mutex);

    for (size_t i = 0; i < numThreads; ++i)
    {
      threads[i] = std::thread(std::bind(&popFrontTester, std::ref(args)));
      args.cv.wait(lock, [&] { return args.count != i + 1; });
    }

    for (size_t i = 0; i < numThreads; ++i)
    {
      threads[i + numThreads] = std::thread(std::bind(&pushBackTester, std::ref(args)));
      args.cv.wait(lock, [&] { return args.count != numThreads + i + 1; });
    }

    args.runSignal = args.runSignal + 1;
  }

  for (auto& thread : threads)
  {
    thread.join();
  }

  REQUIRE(0u == args.queue.size());
}

TEST_CASE("ABA empty")
{
  // Verify we avoid the ABA problem, where multiple threads try to push an
  // object to the same "empty" position in the queue.

  static constexpr size_t numThreads = 50;
  static constexpr size_t numValues = 6;
  static constexpr size_t numIterations = 1000;
  static constexpr size_t numEntries = numThreads * numValues;

  char block[numEntries];

  for (size_t i = 0; i < numIterations; ++i)
  {
    util::Barrier barrier{numThreads + 1};

    Queue<char*> queue{numEntries + 1};

    std::array<std::thread, numThreads + 1> threads;

    char* nextValue[numThreads];
    char* lastValue[numThreads];

    for (size_t j = 0; j < numThreads; ++j)
    {
      nextValue[j] = block + (numValues * j);
      lastValue[j] = block + (numValues * (j + 1)) - 1;

      threads[j] =
          std::thread([&, n = nextValue[j], l = lastValue[j]] { abaThread(n, l, queue, barrier); });
    }

    threads[numThreads] = std::thread([&] {
      std::this_thread::sleep_for(100us);
      barrier.Block();
    });

    for (size_t j = 0; j < numEntries; ++j)
    {
      char* val = queue.popFront();

      size_t k = 0;

      for (k = 0; k < numThreads; ++k)
      {
        if (val == nextValue[k])
        {
          nextValue[k] += (val == lastValue[k] ? 0 : 1);
          REQUIRE(nextValue[k] <= lastValue[k]);
          break;
        }
      }

      REQUIRE(k < numThreads);
    }

    for (auto& thread : threads)
    {
      thread.join();
    }

    REQUIRE(0u == queue.size());
  }
}

TEST_CASE("Generation count")
{
  // Verify functionality after running through a full cycle (and invoking the
  // generation rollover logic).
  // For a queue of size 3, this is currently 508 cycles, implying we need to go
  // through at least 3048 objects (3 * 508 * 2) to trigger this logic twice.
  static constexpr size_t numThreads = 6;
  static constexpr size_t queueSize = 3;
  static constexpr size_t numEntries = 3060;
  static constexpr size_t numValues = numEntries / numThreads;

  char block[numEntries];

  util::Barrier barrier{numThreads + 1};

  Queue<char*> queue{queueSize};

  std::array<std::thread, numThreads + 1> threads;

  char* nextValue[numThreads];
  char* lastValue[numThreads];

  for (size_t j = 0; j < numThreads; ++j)
  {
    nextValue[j] = block + (numValues * j);
    lastValue[j] = block + (numValues * (j + 1)) - 1;

    threads[j] =
        std::thread([&, n = nextValue[j], l = lastValue[j]] { abaThread(n, l, queue, barrier); });
  }

  threads[numThreads] = std::thread([&] {
    std::this_thread::sleep_for(100ms);
    barrier.Block();
  });

  for (size_t j = 0; j < numEntries; ++j)
  {
    char* val = queue.popFront();

    size_t k = 0;

    for (k = 0; k < numThreads; ++k)
    {
      if (val == nextValue[k])
      {
        nextValue[k] += (val == lastValue[k] ? 0 : 1);
        REQUIRE(nextValue[k] <= lastValue[k]);
        break;
      }
    }

    REQUIRE(k < numThreads);
  }

  for (auto& thread : threads)
  {
    thread.join();
  }

  REQUIRE(0u == queue.size());
}

TEST_CASE("Basic exception safety")
{
  ExceptionTester::throwFrom = std::this_thread::get_id();

  Queue<ExceptionTester> queue{1};

  REQUIRE_THROWS_AS(queue.pushBack(ExceptionTester()), Exception);

  ExceptionTester::throwFrom = std::thread::id();
}

TEST_CASE("Exception safety")
{
  ExceptionTester::throwFrom = std::thread::id();
  static constexpr size_t queueSize = 3;

  Queue<ExceptionTester> queue{queueSize};

  REQUIRE(QueueReturn::Success == queue.pushBack(ExceptionTester()));
  REQUIRE(QueueReturn::Success == queue.pushBack(ExceptionTester()));
  REQUIRE(QueueReturn::Success == queue.pushBack(ExceptionTester()));
  REQUIRE(QueueReturn::Success != queue.tryPushBack(ExceptionTester()));

  util::Semaphore semaphore{0};

  std::atomic_size_t caught = {0};

  std::thread producer(
      std::bind(&exceptionProducer, std::ref(queue), std::ref(semaphore), std::ref(caught)));

  ExceptionTester::throwFrom = std::this_thread::get_id();

  REQUIRE_THROWS_AS(queue.popFront(), Exception);

  using namespace std::literals;
  // Now the queue is not full, and the producer thread can start adding items.
  REQUIRE(semaphore.waitFor(1s));

  REQUIRE(queueSize == queue.size());

  REQUIRE_THROWS_AS(queue.popFront(), Exception);

  // Now the queue is not full, and the producer thread can start adding items.
  REQUIRE(semaphore.waitFor(1s));

  REQUIRE(queueSize == queue.size());

  // Pushing into the queue with exception empties the queue.
  ExceptionTester::throwFrom = producer.get_id();

  // pop an item to unblock the pusher
  (void)queue.popFront();

  REQUIRE(semaphore.waitFor(1s));

  REQUIRE(1u == caught);

  REQUIRE(0u == queue.size());
  REQUIRE(queue.empty());

  // after throwing, the queue works fine.

  REQUIRE(QueueReturn::Success == queue.pushBack(ExceptionTester()));
  REQUIRE(QueueReturn::Success == queue.pushBack(ExceptionTester()));
  REQUIRE(QueueReturn::Success == queue.pushBack(ExceptionTester()));
  REQUIRE(QueueReturn::Success != queue.tryPushBack(ExceptionTester()));

  ExceptionTester::throwFrom = std::thread::id();

  producer.join();
}

TEST_CASE("Move it")
{
  static constexpr size_t queueSize = 40;

  Queue<MoveTester> queue{queueSize};

  size_t counter = 0;

  queue.pushBack(MoveTester{counter, 0});

  REQUIRE(1u == counter);

  MoveTester tester2(counter, 2);
  queue.pushBack(std::move(tester2));

  REQUIRE(tester2.moved);
  REQUIRE(2u == counter);

  REQUIRE(QueueReturn::Success == queue.tryPushBack(MoveTester{counter, 3}));
  REQUIRE(3u == counter);

  MoveTester tester4(counter, 4);
  REQUIRE(QueueReturn::Success == queue.tryPushBack(std::move(tester4)));

  REQUIRE(tester4.moved);
  REQUIRE(4u == counter);

  MoveTester popped = queue.popFront();
  (void)popped;

  REQUIRE(5u == counter);

  std::optional<MoveTester> optPopped = queue.tryPopFront();

  REQUIRE(optPopped);

  // Moved twice here to construct the optional.
  REQUIRE(6u == counter);
}

TEST_CASE("popFrontOrDisabled drains and wakes on disable")
{
  Queue<int> queue{16};
  queue.pushBack(1);
  queue.pushBack(2);
  queue.disable();

  auto first = queue.popFrontOrDisabled();
  REQUIRE(first.has_value());
  REQUIRE(*first == 1);

  auto second = queue.popFrontOrDisabled();
  REQUIRE(second.has_value());
  REQUIRE(*second == 2);

  REQUIRE_FALSE(queue.popFrontOrDisabled().has_value());
}

TEST_CASE("popFrontOrDisabled wakes sleeping consumers on disable")
{
  static constexpr size_t numConsumers = 4;
  Queue<int> queue{64};
  std::atomic<size_t> exited{0};
  std::atomic<int> sum{0};

  std::array<std::thread, numConsumers> consumers;
  for (auto& th : consumers)
  {
    th = std::thread([&] {
      while (auto val = queue.popFrontOrDisabled())
      {
        sum.fetch_add(*val, std::memory_order_relaxed);
      }
      exited.fetch_add(1, std::memory_order_relaxed);
    });
  }

  // Give consumers time to block in the waiter, then push a burst and disable.
  std::this_thread::sleep_for(10ms);
  int expected = 0;
  for (int i = 1; i <= 50; ++i)
  {
    expected += i;
    REQUIRE(queue.tryPushBack(i) == QueueReturn::Success);
  }
  std::this_thread::sleep_for(10ms);
  queue.disable();

  for (auto& th : consumers)
    th.join();

  REQUIRE(exited.load() == numConsumers);
  REQUIRE(sum.load() == expected);
}

TEST_CASE("popFrontWithTimeout times out and wakes on push")
{
  Queue<int> queue{4};
  REQUIRE_FALSE(queue.popFrontWithTimeout(5ms).has_value());

  std::thread producer([&] {
    std::this_thread::sleep_for(5ms);
    queue.pushBack(42);
  });

  auto val = queue.popFrontWithTimeout(500ms);
  producer.join();

  REQUIRE(val.has_value());
  REQUIRE(*val == 42);
}

TEST_CASE("Queue drain and drainTo respect bounds and preserve FIFO order")
{
  Queue<int> queue(8);
  REQUIRE(queue.drain().empty());

  for (int i = 1; i <= 5; ++i)
    REQUIRE(queue.tryPushBack(i) == QueueReturn::Success);

  std::vector<int> partial{0};
  REQUIRE(queue.drainTo(partial, 2) == 2);
  REQUIRE(partial == std::vector<int>{0, 1, 2});

  auto rest = queue.drain();
  REQUIRE(rest == std::vector<int>{3, 4, 5});
  REQUIRE(queue.empty());
  REQUIRE(queue.drainTo(partial, 0) == 0);
}

TEST_CASE("OrderedCompletionQueue reorders completions and coalesces flush triggers")
{
  OrderedCompletionQueue<int, 32, 4> queue;
  const uint64_t t0 = queue.AllocateTicket();
  const uint64_t t1 = queue.AllocateTicket();
  const uint64_t t2 = queue.AllocateTicket();
  const uint64_t t3 = queue.AllocateTicket();
  REQUIRE(t0 == 0);
  REQUIRE(t3 == 3);

  int scheduled = 0;
  auto schedule = [&]() { ++scheduled; };

  queue.Complete(t2, 20, schedule);
  queue.Complete(t0, 0, schedule);
  queue.Complete(t3, 30, schedule);
  queue.Complete(t1, 10, schedule);
  REQUIRE(scheduled == 1);

  std::vector<int> delivered;
  queue.Drain([&](int&& v) { delivered.push_back(v); });
  REQUIRE(delivered == std::vector<int>{0, 10, 20, 30});

  // Subsequent completion schedules a new flush.
  const uint64_t t4 = queue.AllocateTicket();
  queue.Complete(t4, 40, schedule);
  REQUIRE(scheduled == 2);
  queue.Drain([&](int&& v) { delivered.push_back(v); });
  REQUIRE(delivered == std::vector<int>{0, 10, 20, 30, 40});
}

TEST_CASE("OrderedCompletionQueue skips missing ticket once reorder window fills")
{
  OrderedCompletionQueue<int, 32, 3> queue;
  const uint64_t t0 = queue.AllocateTicket();
  const uint64_t t1 = queue.AllocateTicket();
  const uint64_t t2 = queue.AllocateTicket();
  const uint64_t t3 = queue.AllocateTicket();
  (void)t0;  // intentionally never completed

  int scheduled = 0;
  auto schedule = [&]() { ++scheduled; };

  queue.Complete(t1, 10, schedule);
  queue.Complete(t2, 20, schedule);
  queue.Complete(t3, 30, schedule);

  std::vector<int> delivered;
  queue.Drain([&](int&& v) { delivered.push_back(v); });
  REQUIRE(delivered == std::vector<int>{10, 20, 30});
}

TEST_CASE("KeyedOrderedCompletionQueue isolates flows and avoids cross-flow HOL blocking")
{
  KeyedOrderedCompletionQueue<int, std::pair<int, int>, 64, 4> queue;
  const auto a0 = queue.AllocateTicket(1);
  const auto a1 = queue.AllocateTicket(1);
  const auto b0 = queue.AllocateTicket(2);
  const auto b1 = queue.AllocateTicket(2);

  int scheduled = 0;
  auto schedule = [&]() { ++scheduled; };

  // Flow 1 stalls on a0 while a1 finishes; flow 2 completes out of order.
  queue.Complete(1, a1, {1, 1}, schedule);
  queue.Complete(2, b1, {2, 1}, schedule);
  queue.Complete(2, b0, {2, 0}, schedule);
  REQUIRE(scheduled == 1);

  std::vector<std::pair<int, int>> delivered;
  queue.Drain([&](std::pair<int, int>&& v) { delivered.push_back(v); });
  REQUIRE(delivered == std::vector<std::pair<int, int>>{{2, 0}, {2, 1}});

  // Once a0 arrives, flow 1 delivers a0 then a1 in order.
  queue.Complete(1, a0, {1, 0}, schedule);
  REQUIRE(scheduled == 2);
  queue.Drain([&](std::pair<int, int>&& v) { delivered.push_back(v); });
  REQUIRE(delivered == std::vector<std::pair<int, int>>{{2, 0}, {2, 1}, {1, 0}, {1, 1}});
}

TEST_CASE("KeyedOrderedCompletionQueue delivers round-robin across ready flows")
{
  KeyedOrderedCompletionQueue<int, std::pair<int, int>, 64, 8> queue;
  const auto a0 = queue.AllocateTicket(1);
  const auto a1 = queue.AllocateTicket(1);
  const auto b0 = queue.AllocateTicket(2);
  const auto b1 = queue.AllocateTicket(2);
  const auto c0 = queue.AllocateTicket(3);
  const auto c1 = queue.AllocateTicket(3);

  auto noop = []() {};
  // Complete all of flow 1 first, then flow 2, then flow 3.
  queue.Complete(1, a0, {1, 0}, noop);
  queue.Complete(1, a1, {1, 1}, noop);
  queue.Complete(2, b0, {2, 0}, noop);
  queue.Complete(2, b1, {2, 1}, noop);
  queue.Complete(3, c0, {3, 0}, noop);
  queue.Complete(3, c1, {3, 1}, noop);

  std::vector<std::pair<int, int>> delivered;
  queue.Drain([&](std::pair<int, int>&& v) { delivered.push_back(v); });
  // Pass 1: 1, 2, 3; Pass 2: 1, 2, 3.
  REQUIRE(
      delivered
      == std::vector<std::pair<int, int>>{{1, 0}, {2, 0}, {3, 0}, {1, 1}, {2, 1}, {3, 1}});

  // Next drain rotates starting flow so flow 2 goes first.
  const auto a2 = queue.AllocateTicket(1);
  const auto b2 = queue.AllocateTicket(2);
  const auto c2 = queue.AllocateTicket(3);
  queue.Complete(1, a2, {1, 2}, noop);
  queue.Complete(2, b2, {2, 2}, noop);
  queue.Complete(3, c2, {3, 2}, noop);

  delivered.clear();
  queue.Drain([&](std::pair<int, int>&& v) { delivered.push_back(v); });
  REQUIRE(delivered == std::vector<std::pair<int, int>>{{2, 2}, {3, 2}, {1, 2}});
}

TEST_CASE("KeyedOrderedCompletionQueue scopes reorder window skips and handles EraseKey/PruneKeys")
{
  KeyedOrderedCompletionQueue<int, std::pair<int, int>, 64, 3> queue;
  const auto a0 = queue.AllocateTicket(1);
  const auto a1 = queue.AllocateTicket(1);
  const auto a2 = queue.AllocateTicket(1);
  const auto a3 = queue.AllocateTicket(1);
  const auto b0 = queue.AllocateTicket(2);
  const auto b1 = queue.AllocateTicket(2);
  (void)a0;  // dropped for flow 1 only

  auto noop = []() {};
  queue.Complete(1, a1, {1, 1}, noop);
  queue.Complete(1, a2, {1, 2}, noop);
  queue.Complete(1, a3, {1, 3}, noop);
  // Flow 2 only has b1 completed (b0 still in flight); must NOT be skipped by flow 1's window.
  queue.Complete(2, b1, {2, 1}, noop);

  std::vector<std::pair<int, int>> delivered;
  queue.Drain([&](std::pair<int, int>&& v) { delivered.push_back(v); });
  REQUIRE(delivered == std::vector<std::pair<int, int>>{{1, 1}, {1, 2}, {1, 3}});

  // Re-entrant EraseKey during Drain and stale completion after EraseKey must be safe.
  const auto c0 = queue.AllocateTicket(3);
  const auto c1 = queue.AllocateTicket(3);
  queue.Complete(2, b0, {2, 0}, noop);
  queue.Complete(3, c0, {3, 0}, noop);
  queue.Complete(3, c1, {3, 1}, noop);

  delivered.clear();
  queue.Drain([&](std::pair<int, int>&& v) {
    delivered.push_back(v);
    if (v == std::pair<int, int>{3, 0})
      queue.EraseKey(3);
  });
  // Flow 2 delivers both b0 and b1; flow 3 stops after c0 once erased.
  REQUIRE(std::ranges::count(delivered, std::pair<int, int>{2, 0}) == 1);
  REQUIRE(std::ranges::count(delivered, std::pair<int, int>{2, 1}) == 1);
  REQUIRE(std::ranges::count(delivered, std::pair<int, int>{3, 0}) == 1);
  REQUIRE(std::ranges::count(delivered, std::pair<int, int>{3, 1}) == 0);

  // Stale completion for erased key 3 is ignored; PruneKeys removes idle key 1.
  queue.Complete(3, c1, {3, 1}, noop);
  queue.PruneKeys([](int key) { return key == 2; });
  delivered.clear();
  queue.Drain([&](std::pair<int, int>&& v) { delivered.push_back(v); });
  REQUIRE(delivered.empty());
}

TEST_CASE("KeyedOrderedCompletionQueue rechecks reorder window after delivering contiguous prefix")
{
  KeyedOrderedCompletionQueue<int, int, 64, 3> queue;
  const auto t0 = queue.AllocateTicket(1);
  const auto t1 = queue.AllocateTicket(1);
  const auto t2 = queue.AllocateTicket(1);
  const auto t3 = queue.AllocateTicket(1);
  const auto t4 = queue.AllocateTicket(1);
  (void)t1;  // dropped after contiguous prefix t0

  auto noop = []() {};
  queue.Complete(1, t0, 0, noop);
  queue.Complete(1, t2, 2, noop);
  queue.Complete(1, t3, 3, noop);
  queue.Complete(1, t4, 4, noop);

  // Delivering t0 leaves 3 pending entries (t2, t3, t4) past the gap at t1, which meets
  // MaxReorderWindow=3 and must skip t1 within the same Drain() without stalling.
  std::vector<int> delivered;
  queue.Drain([&](int&& v) { delivered.push_back(v); });
  REQUIRE(delivered == std::vector<int>{0, 2, 3, 4});

  // Also verify multiple consecutive gaps within a single Drain().
  const auto t5 = queue.AllocateTicket(1);
  const auto t6 = queue.AllocateTicket(1);
  const auto t7 = queue.AllocateTicket(1);
  const auto t8 = queue.AllocateTicket(1);
  const auto t9 = queue.AllocateTicket(1);
  const auto t10 = queue.AllocateTicket(1);
  const auto t11 = queue.AllocateTicket(1);
  (void)t6;  // dropped
  (void)t8;  // dropped
  queue.Complete(1, t5, 5, noop);
  queue.Complete(1, t7, 7, noop);
  queue.Complete(1, t9, 9, noop);
  queue.Complete(1, t10, 10, noop);
  queue.Complete(1, t11, 11, noop);

  delivered.clear();
  queue.Drain([&](int&& v) { delivered.push_back(v); });
  REQUIRE(delivered == std::vector<int>{5, 7, 9, 10, 11});
}

TEST_CASE("KeyedOrderedCompletionQueue rejects stale completions after EraseKey and key reuse")
{
  KeyedOrderedCompletionQueue<int, int, 64, 4> queue;
  auto noop = []() {};

  const auto old0 = queue.AllocateTicket(1);
  const auto old1 = queue.AllocateTicket(1);
  // Queue old0 before erasing the flow (still buffered in m_Completed).
  queue.Complete(1, old0, 100, noop);

  queue.EraseKey(1);

  // Reallocate the same key; ticket generation must differ from the erased flow.
  const auto new0 = queue.AllocateTicket(1);
  const auto new1 = queue.AllocateTicket(1);
  REQUIRE(new0.generation != old0.generation);
  REQUIRE(new0.seq == 0);

  // Complete old1 after reallocation and both new tickets out of order.
  queue.Complete(1, old1, 101, noop);
  queue.Complete(1, new1, 201, noop);
  queue.Complete(1, new0, 200, noop);

  std::vector<int> delivered;
  queue.Drain([&](int&& v) { delivered.push_back(v); });
  REQUIRE(delivered == std::vector<int>{200, 201});
}

TEST_CASE("KeyedOrderedCompletionQueue PruneKeys removes expired flows with buffered completions")
{
  KeyedOrderedCompletionQueue<int, int, 64, 4> queue;
  auto noop = []() {};

  // Flow 1 has buffered out-of-order completion t1 waiting on missing t0.
  const auto old0 = queue.AllocateTicket(1);
  const auto old1 = queue.AllocateTicket(1);
  const auto keep0 = queue.AllocateTicket(2);
  queue.Complete(1, old1, 11, noop);
  queue.Complete(2, keep0, 20, noop);

  std::vector<int> delivered;
  queue.Drain([&](int&& v) { delivered.push_back(v); });
  REQUIRE(delivered == std::vector<int>{20});

  // Flow 1 expires while old1 is still buffered; PruneKeys must remove it anyway.
  queue.PruneKeys([](int key) { return key == 2; });

  // Late arrival of old0 must not resurrect or deliver the pruned flow's buffered old1.
  queue.Complete(1, old0, 10, noop);
  delivered.clear();
  queue.Drain([&](int&& v) { delivered.push_back(v); });
  REQUIRE(delivered.empty());

  // Reusing key 1 after pruning starts a fresh generation cleanly.
  const auto fresh0 = queue.AllocateTicket(1);
  REQUIRE(fresh0.generation != old0.generation);
  queue.Complete(1, fresh0, 30, noop);
  queue.Drain([&](int&& v) { delivered.push_back(v); });
  REQUIRE(delivered == std::vector<int>{30});
}

TEST_CASE("ShardForPointer distributes aligned pointers deterministically")
{
  REQUIRE(ShardForPointer(nullptr, 0) == 0);
  REQUIRE(ShardForPointer(nullptr, 1) == 0);

  constexpr size_t NumShards = 4;
  std::array<size_t, NumShards> counts{};
  for (uintptr_t i = 0; i < 256; ++i)
  {
    // Simulate 64-byte aligned heap objects where low bits are always zero.
    const auto* ptr = reinterpret_cast<const void*>((i + 1) * 64);
    const size_t s1 = ShardForPointer(ptr, NumShards);
    const size_t s2 = ShardForPointer(ptr, NumShards);
    REQUIRE(s1 == s2);
    REQUIRE(s1 < NumShards);
    ++counts[s1];
  }
  for (size_t c : counts)
    REQUIRE(c > 0);
}

TEST_CASE("Queue::drainTo drains into queue adaptors")
{
  Queue<int> src{16};
  REQUIRE(src.tryPushBack(30) == QueueReturn::Success);
  REQUIRE(src.tryPushBack(10) == QueueReturn::Success);
  REQUIRE(src.tryPushBack(20) == QueueReturn::Success);
  REQUIRE(src.tryPushBack(40) == QueueReturn::Success);

  std::priority_queue<int, std::vector<int>, std::greater<>> minHeap;
  REQUIRE(src.drainTo(minHeap, 0) == 0);
  REQUIRE(minHeap.empty());

  REQUIRE(src.drainTo(minHeap, 2) == 2);
  REQUIRE(minHeap.size() == 2);
  REQUIRE(src.size() == 2);

  REQUIRE(src.drainTo(minHeap) == 2);
  REQUIRE(src.empty());
  REQUIRE(minHeap.size() == 4);

  std::vector<int> ordered;
  while (not minHeap.empty())
  {
    ordered.push_back(minHeap.top());
    minHeap.pop();
  }
  REQUIRE(ordered == std::vector<int>{10, 20, 30, 40});
}

TEST_CASE("KeyedOrderedCompletionQueue skips tickets dropped when completion ring is full")
{
  // Small ring (capacity 2) with large reorder window (64): a low-volume flow with only 1
  // subsequent completion must still recover immediately when an earlier ticket overflows.
  KeyedOrderedCompletionQueue<int, int, 2, 64> queue;
  const auto a0 = queue.AllocateTicket(1);
  const auto a1 = queue.AllocateTicket(1);
  const auto b0 = queue.AllocateTicket(2);
  const auto b1 = queue.AllocateTicket(2);

  size_t flushes = 0;
  auto schedule = [&]() { ++flushes; };

  // Fill the 2-slot completion ring with flow 2's entries, then overflow with flow 1's a0.
  queue.Complete(2, b0, 200, schedule);
  queue.Complete(2, b1, 201, schedule);
  queue.Complete(1, a0, 100, schedule);  // ring full -> recorded in m_Dropped
  REQUIRE(flushes == 1);

  std::vector<int> delivered;
  queue.Drain([&](int&& v) { delivered.push_back(v); });
  REQUIRE(delivered == std::vector<int>{200, 201});

  // Flow 1's next completion a1 must deliver immediately without waiting for 64 buffered items.
  delivered.clear();
  queue.Complete(1, a1, 101, schedule);
  queue.Drain([&](int&& v) { delivered.push_back(v); });
  REQUIRE(delivered == std::vector<int>{101});
}

TEST_CASE("KeyedOrderedCompletionQueue recovers stalled gap after MaxReorderDelay")
{
  KeyedOrderedCompletionQueue<int, int, 16, 64> queue;
  using Queue_t = decltype(queue);
  using Clock_t = Queue_t::Clock;
  const auto t0 = queue.AllocateTicket(1);
  (void)t0;  // never completed
  const auto t1 = queue.AllocateTicket(1);

  const auto start = Clock_t::now();
  queue.Complete(1, t1, 42, [] {});

  std::vector<int> delivered;
  REQUIRE(
      queue.Drain([&](int&& v) { delivered.push_back(v); }, start)
      == start + Queue_t::MaxReorderDelay);
  REQUIRE(delivered.empty());

  REQUIRE(
      queue.Drain([&](int&& v) { delivered.push_back(v); }, start + Queue_t::MaxReorderDelay - 1ms)
      == start + Queue_t::MaxReorderDelay);
  REQUIRE(delivered.empty());

  REQUIRE_FALSE(
      queue.Drain([&](int&& v) { delivered.push_back(v); }, start + Queue_t::MaxReorderDelay)
          .has_value());
  REQUIRE(delivered == std::vector<int>{42});
  REQUIRE_FALSE(queue.NextGapDeadline().has_value());
  REQUIRE_FALSE(queue.HasStalledGap(start + Queue_t::MaxReorderDelay));

  // Late arrival of skipped ticket t0 must be discarded so per-flow order is never reversed.
  delivered.clear();
  queue.Complete(1, t0, 99, [] {});
  REQUIRE_FALSE(
      queue.Drain([&](int&& v) { delivered.push_back(v); }, start + Queue_t::MaxReorderDelay)
          .has_value());
  REQUIRE(delivered.empty());
}

TEST_CASE("OrderedCompletionQueue skips overflow-dropped tickets and exposes gap deadline")
{
  OrderedCompletionQueue<int, 2, 64> queue;
  using Queue_t = decltype(queue);
  using Clock_t = Queue_t::Clock;
  const auto t0 = queue.AllocateTicket();
  const auto t1 = queue.AllocateTicket();
  const auto t2 = queue.AllocateTicket();
  const auto t3 = queue.AllocateTicket();

  size_t flushes = 0;
  auto schedule = [&]() { ++flushes; };

  // Fill the 2-slot completion ring with out-of-order tickets, then overflow with t0.
  queue.Complete(t1, 10, schedule);
  queue.Complete(t2, 20, schedule);
  queue.Complete(t0, 0, schedule);  // ring full -> recorded in m_Dropped
  REQUIRE(flushes == 1);

  std::vector<int> delivered;
  REQUIRE_FALSE(queue.Drain([&](int&& v) { delivered.push_back(v); }).has_value());
  REQUIRE(delivered == std::vector<int>{10, 20});
  REQUIRE_FALSE(queue.NextGapDeadline().has_value());

  // Missing t3 followed by t4 exposes a bounded deadline and recovers once reached.
  const auto t4 = queue.AllocateTicket();
  (void)t3;
  const auto start = Clock_t::now();
  delivered.clear();
  queue.Complete(t4, 40, schedule);
  REQUIRE(
      queue.Drain([&](int&& v) { delivered.push_back(v); }, start)
      == start + Queue_t::MaxReorderDelay);
  REQUIRE(delivered.empty());
  REQUIRE(queue.NextGapDeadline() == start + Queue_t::MaxReorderDelay);
  REQUIRE_FALSE(queue.HasStalledGap(start));
  REQUIRE(queue.HasStalledGap(start + Queue_t::MaxReorderDelay));

  REQUIRE_FALSE(
      queue.Drain([&](int&& v) { delivered.push_back(v); }, start + Queue_t::MaxReorderDelay)
          .has_value());
  REQUIRE(delivered == std::vector<int>{40});
  REQUIRE_FALSE(queue.NextGapDeadline().has_value());

  // Late arrival of skipped ticket t3 must be discarded rather than delivered out of order.
  delivered.clear();
  queue.Complete(t3, 30, schedule);
  queue.Drain([&](int&& v) { delivered.push_back(v); }, start + Queue_t::MaxReorderDelay);
  REQUIRE(delivered.empty());

  // If a predecessor completes into m_Completed before Drain runs at the deadline, it must be
  // merged and delivered in order before any timeout skip occurs.
  const auto t5 = queue.AllocateTicket();
  const auto t6 = queue.AllocateTicket();
  delivered.clear();
  queue.Complete(t6, 60, schedule);
  queue.Drain([&](int&& v) { delivered.push_back(v); }, start);
  REQUIRE(delivered.empty());
  queue.Complete(t5, 50, schedule);
  queue.Drain([&](int&& v) { delivered.push_back(v); }, start + Queue_t::MaxReorderDelay);
  REQUIRE(delivered == std::vector<int>{50, 60});
}

TEST_CASE("OrderedCompletionQueue bounds dropped-only gaps via window and deadline")
{
  // Capacity 2 completion ring, reorder window 3.
  OrderedCompletionQueue<int, 2, 3> queue;
  using Queue_t = decltype(queue);
  using Clock_t = Queue_t::Clock;

  const auto start = Clock_t::now();

  // Deliver t0 so nextDeliverTicket becomes 1; t0 can now fill m_Completed as a stale completion
  // while t1 is missing, leaving m_Pending empty and routing subsequent tickets to m_Dropped.
  const auto t0 = queue.AllocateTicket();
  std::vector<int> delivered;
  queue.Complete(t0, 0, [] {});
  REQUIRE_FALSE(queue.Drain([&](int&& v) { delivered.push_back(v); }, start).has_value());
  REQUIRE(delivered == std::vector<int>{0});

  const auto t1 = queue.AllocateTicket();
  (void)t1;  // never completed
  const auto t2 = queue.AllocateTicket();
  const auto t3 = queue.AllocateTicket();
  const auto t4 = queue.AllocateTicket();
  const auto t5 = queue.AllocateTicket();
  const auto t6 = queue.AllocateTicket();
  const auto t7 = queue.AllocateTicket();

  // Fill the 2-slot m_Completed ring with stale t0 entries, then drop t2 with empty m_Pending.
  queue.Complete(t0, 0, [] {});
  queue.Complete(t0, 0, [] {});
  queue.Complete(t2, 20, [] {});

  delivered.clear();
  REQUIRE(
      queue.Drain([&](int&& v) { delivered.push_back(v); }, start)
      == start + Queue_t::MaxReorderDelay);
  REQUIRE(delivered.empty());

  // At the deadline, missing t1 and dropped t2 are skipped so nextDeliverTicket advances to 3.
  REQUIRE_FALSE(
      queue.Drain([&](int&& v) { delivered.push_back(v); }, start + Queue_t::MaxReorderDelay)
          .has_value());
  REQUIRE(delivered.empty());

  // Missing t3 while t4, t5, t6 drop into m_Dropped with m_Pending empty:
  // after 2 drops (< MaxReorderWindow) a gap deadline is exposed; the 3rd drop reaches
  // MaxReorderWindow and immediately advances past t3..t6, clearing m_DroppedTickets.
  (void)t3;
  queue.Complete(t0, 0, [] {});
  queue.Complete(t0, 0, [] {});
  queue.Complete(t4, 40, [] {});
  queue.Complete(t5, 50, [] {});
  REQUIRE(
      queue.Drain([&](int&& v) { delivered.push_back(v); }, start + Queue_t::MaxReorderDelay)
      == start + Queue_t::MaxReorderDelay + Queue_t::MaxReorderDelay);
  REQUIRE(delivered.empty());

  queue.Complete(t0, 0, [] {});
  queue.Complete(t0, 0, [] {});
  queue.Complete(t6, 60, [] {});
  REQUIRE_FALSE(
      queue.Drain([&](int&& v) { delivered.push_back(v); }, start + Queue_t::MaxReorderDelay)
          .has_value());
  REQUIRE(delivered.empty());

  // After advancing past t3..t6, t7 is immediately deliverable without stalling.
  queue.Complete(t7, 70, [] {});
  REQUIRE_FALSE(
      queue.Drain([&](int&& v) { delivered.push_back(v); }, start + Queue_t::MaxReorderDelay)
          .has_value());
  REQUIRE(delivered == std::vector<int>{70});
}

TEST_CASE("KeyedOrderedCompletionQueue bounds dropped-only gaps when another flow fills the ring")
{
  // Capacity 2 completion ring, reorder window 3.
  KeyedOrderedCompletionQueue<int, int, 2, 3> queue;
  using Queue_t = decltype(queue);
  using Clock_t = Queue_t::Clock;

  const auto start = Clock_t::now();

  // Flow 1: missing f1_0; Flow 2 fills the 2-slot m_Completed ring so Flow 1's completions drop
  // into m_Dropped while Flow 1's pending map remains completely empty.
  const auto f1_0 = queue.AllocateTicket(1);
  (void)f1_0;
  const auto f1_1 = queue.AllocateTicket(1);
  const auto f1_2 = queue.AllocateTicket(1);
  const auto f1_3 = queue.AllocateTicket(1);
  const auto f1_4 = queue.AllocateTicket(1);

  const auto f2_0 = queue.AllocateTicket(2);
  const auto f2_1 = queue.AllocateTicket(2);
  queue.Complete(2, f2_0, 200, [] {});
  queue.Complete(2, f2_1, 201, [] {});

  // Flow 1 drops f1_1 while pending is empty -> must still expose a gap deadline.
  queue.Complete(1, f1_1, 101, [] {});

  std::vector<int> delivered;
  const auto deadline = queue.Drain([&](int&& v) { delivered.push_back(v); }, start);
  REQUIRE(delivered == std::vector<int>{200, 201});
  REQUIRE(deadline == start + Queue_t::MaxReorderDelay);

  // At the deadline, Flow 1 advances past missing f1_0 and dropped f1_1 (nextDeliverTicket = 2).
  delivered.clear();
  REQUIRE_FALSE(
      queue.Drain([&](int&& v) { delivered.push_back(v); }, start + Queue_t::MaxReorderDelay)
          .has_value());
  REQUIRE(delivered.empty());

  // Now f1_2 is missing while f1_3, f1_4, f1_5 overflow into m_Dropped with pending still empty:
  // after 2 drops (< MaxReorderWindow) a deadline is exposed; the 3rd drop hits MaxReorderWindow
  // and immediately clears flow.dropped.
  const auto f1_5 = queue.AllocateTicket(1);
  const auto f1_6 = queue.AllocateTicket(1);
  (void)f1_2;
  const auto f2_2 = queue.AllocateTicket(2);
  const auto f2_3 = queue.AllocateTicket(2);
  queue.Complete(2, f2_2, 202, [] {});
  queue.Complete(2, f2_3, 203, [] {});
  queue.Complete(1, f1_3, 103, [] {});
  queue.Complete(1, f1_4, 104, [] {});

  delivered.clear();
  REQUIRE(
      queue.Drain([&](int&& v) { delivered.push_back(v); }, start + Queue_t::MaxReorderDelay)
      == start + Queue_t::MaxReorderDelay + Queue_t::MaxReorderDelay);
  REQUIRE(delivered == std::vector<int>{202, 203});

  const auto f2_4 = queue.AllocateTicket(2);
  const auto f2_5 = queue.AllocateTicket(2);
  queue.Complete(2, f2_4, 204, [] {});
  queue.Complete(2, f2_5, 205, [] {});
  queue.Complete(1, f1_5, 105, [] {});

  delivered.clear();
  REQUIRE_FALSE(
      queue.Drain([&](int&& v) { delivered.push_back(v); }, start + Queue_t::MaxReorderDelay)
          .has_value());
  REQUIRE(delivered == std::vector<int>{204, 205});

  // Flow 1's next ticket f1_6 delivers immediately (all dropped tickets were cleared).
  delivered.clear();
  queue.Complete(1, f1_6, 106, [] {});
  REQUIRE_FALSE(
      queue.Drain([&](int&& v) { delivered.push_back(v); }, start + Queue_t::MaxReorderDelay)
          .has_value());
  REQUIRE(delivered == std::vector<int>{106});
}

TEST_CASE("KeyedOrderedCompletionQueue Drop skips ticket immediately without stalling flow")
{
  KeyedOrderedCompletionQueue<int, int, 16, 8> queue;
  using Clock_t = decltype(queue)::Clock;
  const auto start = Clock_t::now();

  const auto t0 = queue.AllocateTicket(1);
  const auto t1 = queue.AllocateTicket(1);
  const auto t2 = queue.AllocateTicket(1);
  const auto t3 = queue.AllocateTicket(1);

  int flushes = 0;
  auto schedule = [&flushes]() { ++flushes; };

  // Completing t1 while t0 is missing stalls delivery behind a gap deadline.
  queue.Complete(1, t1, 101, schedule);
  REQUIRE(flushes == 1);
  std::vector<int> delivered;
  REQUIRE(queue.Drain([&delivered](int&& v) { delivered.push_back(v); }, start).has_value());
  REQUIRE(delivered.empty());

  // Dropping t0 releases t1 immediately on the same timestamp with no gap remaining.
  queue.Drop(1, t0, schedule);
  REQUIRE(flushes == 2);
  REQUIRE_FALSE(queue.Drain([&delivered](int&& v) { delivered.push_back(v); }, start).has_value());
  REQUIRE(delivered == std::vector<int>{101});

  // Dropping t2 then completing t3 coalesces the flush trigger and delivers only t3.
  delivered.clear();
  queue.Drop(1, t2, schedule);
  queue.Complete(1, t3, 103, schedule);
  REQUIRE(flushes == 3);
  REQUIRE_FALSE(queue.Drain([&delivered](int&& v) { delivered.push_back(v); }, start).has_value());
  REQUIRE(delivered == std::vector<int>{103});

  // Stale Drop after EraseKey and key reuse must not discard the new generation's ticket.
  queue.EraseKey(1);
  const auto new_t0 = queue.AllocateTicket(1);
  delivered.clear();
  queue.Drop(1, t0, schedule);
  queue.Complete(1, new_t0, 200, schedule);
  REQUIRE_FALSE(queue.Drain([&delivered](int&& v) { delivered.push_back(v); }, start).has_value());
  REQUIRE(delivered == std::vector<int>{200});
}

TEST_CASE("KeyedOrderedCompletionQueue tracks only active flows and clears them on drain and erase")
{
  KeyedOrderedCompletionQueue<int, int, 64, 8> queue;
  using Clock_t = decltype(queue)::Clock;
  const auto start = Clock_t::now();

  // Allocate 2000 idle flows that never receive completions.
  for (int key = 1; key <= 2000; ++key)
    (void)queue.AllocateTicket(key);
  REQUIRE(queue.FlowCount() == 2000);
  REQUIRE(queue.ActiveFlowCount() == 0);

  // Completing a single flow activates only that flow and clears ActiveFlowCount after Drain.
  const auto t0 = queue.AllocateTicket(42);
  int flushes = 0;
  auto schedule = [&flushes]() { ++flushes; };
  queue.Complete(42, t0, 4200, schedule);
  REQUIRE(flushes == 1);

  std::vector<int> delivered;
  // Flow 42 already had ticket 0 allocated above; t0 is ticket 1, so it buffers behind a gap.
  const auto deadline = queue.Drain([&delivered](int&& v) { delivered.push_back(v); }, start);
  REQUIRE(deadline.has_value());
  REQUIRE(queue.ActiveFlowCount() == 1);
  REQUIRE(delivered.empty());

  // Advancing past MaxReorderDelay skips the gap, delivers 4200, and deactivates flow 42.
  const auto after = start + decltype(queue)::MaxReorderDelay + std::chrono::milliseconds{1};
  REQUIRE_FALSE(queue.Drain([&delivered](int&& v) { delivered.push_back(v); }, after).has_value());
  REQUIRE(delivered == std::vector<int>{4200});
  REQUIRE(queue.ActiveFlowCount() == 0);

  // EraseKey and PruneKeys clean both m_Flows and m_ActiveFlows.
  const auto gap_t = queue.AllocateTicket(7);
  (void)queue.AllocateTicket(8);
  const auto gap_t8 = queue.AllocateTicket(8);
  queue.Complete(7, gap_t, 700, schedule);
  queue.Complete(8, gap_t8, 800, schedule);
  (void)queue.Drain([](int&&) {}, after);
  REQUIRE(queue.ActiveFlowCount() == 2);

  queue.EraseKey(7);
  REQUIRE(queue.FlowCount() == 1999);
  REQUIRE(queue.ActiveFlowCount() == 1);

  queue.PruneKeys([](int key) { return key > 1000; });
  REQUIRE(queue.FlowCount() == 1000);
  REQUIRE(queue.ActiveFlowCount() == 0);
}
