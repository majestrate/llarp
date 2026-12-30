#include <actor_test_util.hpp>
#include <llarp_test.hpp>
#include <test_router_harness.hpp>

#include <llarp/config/config.hpp>
#include <llarp/config/key_manager.hpp>
#include <llarp/crypto/crypto.hpp>
#include <llarp/ev/ev.hpp>
#include <llarp/link/i_link_manager.hpp>
#include <llarp/link/server.hpp>
#include <llarp/link/session.hpp>
#include <llarp/messages/relay_commit.hpp>
#include <llarp/nodedb.hpp>
#include <llarp/profiling.hpp>
#include <llarp/router/i_rc_lookup_handler.hpp>
#include <llarp/router/outbound_session_maker.hpp>
#include <llarp/router/rc_lookup_handler.hpp>
#include <llarp/router/route_poker.hpp>
#include <llarp/runtime/actor.hpp>
#include <llarp/serialize.hpp>
#include <llarp/util/logging.hpp>
#include <llarp/util/time.hpp>

#include <catch2/catch.hpp>
#include <spdlog/sinks/callback_sink.h>
#include <spdlog/spdlog.h>

#include <atomic>
#include <chrono>
#include <condition_variable>
#include <coroutine>
#include <filesystem>
#include <future>
#include <memory>
#include <mutex>
#include <queue>
#include <set>
#include <thread>
#include <vector>

using namespace std::chrono_literals;

namespace
{
  class ThreadedEventLoop final : public llarp::EventLoop
  {
   public:
    std::atomic<bool> stopCalledOnLoopThread{false};
    std::atomic<bool> stopCalledOnLogicActor{false};
    std::function<bool()> isOnLogicActor;

    ThreadedEventLoop() : m_Thread{[this] { run(); }}
    {
      m_Started.get_future().wait();
    }

    ~ThreadedEventLoop() override
    {
      stop();
      if (m_Thread.joinable())
        m_Thread.join();
    }

    void
    run() override
    {
      {
        std::scoped_lock lock{m_Mutex};
        m_ThreadId = std::this_thread::get_id();
      }
      m_Started.set_value();
      while (true)
      {
        std::coroutine_handle<> h;
        {
          std::unique_lock lock{m_Mutex};
          m_CV.wait(lock, [this] { return not m_Running or not m_Tasks.empty(); });
          if (not m_Tasks.empty())
          {
            h = m_Tasks.front();
            m_Tasks.pop();
          }
          else if (not m_Running)
          {
            return;
          }
        }
        if (h)
          h.resume();
      }
    }

    bool
    running() const override
    {
      std::scoped_lock lock{m_Mutex};
      return m_Running;
    }

    llarp_time_t
    time_now() const override
    {
      return llarp::time_now_ms();
    }

    llarp::runtime::Task<void>
    schedule_soon() override
    {
      struct LoopAwaiter
      {
        ThreadedEventLoop& loop;

        bool
        await_ready() const noexcept
        {
          return false;
        }

        void
        await_suspend(std::coroutine_handle<> h) const
        {
          {
            std::scoped_lock lock{loop.m_Mutex};
            loop.m_Tasks.push(h);
          }
          loop.m_CV.notify_one();
        }

        void
        await_resume() const noexcept
        {}
      };
      co_await LoopAwaiter{*this};
    }

    llarp::runtime::Task<void>
    sleep(llarp_time_t, llarp::runtime::Actor& resume_on) override
    {
      std::this_thread::sleep_for(1ms);
      co_await resume_on.defer();
    }

    std::shared_ptr<llarp::EventLoopPoller>
    add_poller(int) override
    {
      throw std::logic_error{"not supported"};
    }

    llarp::runtime::AsyncGenerator<llarp::net::IPPacket>
    add_network_interface(std::shared_ptr<llarp::vpn::NetworkInterface>) override
    {
      co_return;
    }

    std::shared_ptr<llarp::EventLoopTicker>
    make_ticker() override
    {
      return std::make_shared<llarp::test::FakeTicker>();
    }

    void
    stop() override
    {
      if (isOnLogicActor and not stopRecorded.exchange(true, std::memory_order_seq_cst))
      {
        stopCalledOnLoopThread.store(inEventLoop(), std::memory_order_seq_cst);
        stopCalledOnLogicActor.store(isOnLogicActor(), std::memory_order_seq_cst);
      }
      {
        std::scoped_lock lock{m_Mutex};
        m_Running = false;
      }
      m_CV.notify_all();
    }

    std::shared_ptr<llarp::UDPHandle>
    make_udp() override
    {
      throw std::logic_error{"not supported"};
    }

    std::shared_ptr<llarp::EventLoopWakeup>
    make_waker() override
    {
      return std::make_shared<llarp::test::FakeWakeup>();
    }

    std::shared_ptr<llarp::EventLoopRepeater>
    make_repeater() override
    {
      return std::make_shared<llarp::test::FakeRepeater>();
    }

    bool
    inEventLoop() const override
    {
      std::scoped_lock lock{m_Mutex};
      return std::this_thread::get_id() == m_ThreadId;
    }

    void
    wakeup() override
    {
      m_CV.notify_all();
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
      return 1;
    }

    llarp::TCPConnectionPool&
    connection_pool() override
    {
      throw std::logic_error{"not supported"};
    }

   private:
    std::atomic<bool> stopRecorded{false};
    mutable std::mutex m_Mutex;
    std::condition_variable m_CV;
    std::queue<std::coroutine_handle<>> m_Tasks;
    std::thread::id m_ThreadId{};
    bool m_Running{true};
    std::promise<void> m_Started;
    std::thread m_Thread;
  };

  struct DummyLinkEventHandler final : public llarp::ILinkEventHandler
  {
    llarp::RouterContact rc{};

    const llarp::RouterContact&
    GetOurRC() const override
    {
      return rc;
    }

    llarp::runtime::Task<bool>
    HandleLinkMessage(std::shared_ptr<llarp::ILinkSession>, std::span<const byte_t>) override
    {
      co_return true;
    }

    llarp::runtime::Task<bool>
    SignLinkBuffer(llarp::Signature&, std::span<const byte_t>) override
    {
      co_return true;
    }

    llarp::runtime::Task<void>
    OnSessionEstablished(std::shared_ptr<llarp::ILinkSession>, bool) override
    {
      co_return;
    }

    llarp::runtime::Task<void>
    OnSessionRenegotiate(llarp::RouterContact, llarp::RouterContact) override
    {
      co_return;
    }

    llarp::runtime::Task<void>
    OnConnectionTimedOut(std::shared_ptr<llarp::ILinkSession>) override
    {
      co_return;
    }

    llarp::runtime::Task<void>
    OnSessionClosed(llarp::RouterID) override
    {
      co_return;
    }

    void
    OnPumpDone() override
    {}
  };

  struct StubLinkSession final : public llarp::ILinkSession
  {
    llarp::RouterContact remoteRC;
    llarp::SockAddr remoteAddr;
    llarp::ILinkLayer* linkLayer = nullptr;
    bool inbound = false;
    std::atomic<bool> closed{false};
    std::atomic<size_t> startCalls{0};

    StubLinkSession(llarp::RouterContact rc, llarp::ILinkLayer* parent, bool isInbound = false)
        : remoteRC{std::move(rc)}, linkLayer{parent}, inbound{isInbound}
    {}

    llarp::runtime::Task<void>
    Pump() override
    {
      co_return;
    }

    llarp::runtime::Task<void>
    Tick(llarp_time_t) override
    {
      co_return;
    }

    llarp::runtime::Task<DeliveryStatus>
    SendMessageBuffer(Message_t, uint16_t) override
    {
      co_return DeliveryStatus::eDeliverySuccess;
    }

    llarp::runtime::Task<void>
    Start() override
    {
      startCalls.fetch_add(1, std::memory_order_seq_cst);
      co_return;
    }

    llarp::runtime::Task<void>
    Close() override
    {
      closed.store(true, std::memory_order_seq_cst);
      co_return;
    }

    llarp::runtime::Task<bool>
    SendKeepAlive() override
    {
      co_return true;
    }

    bool
    IsEstablished() const override
    {
      return true;
    }

    bool
    TimedOut(llarp_time_t) const override
    {
      return false;
    }

    llarp::PubKey
    GetPubKey() const override
    {
      return remoteRC.pubkey;
    }

    bool
    IsInbound() const override
    {
      return inbound;
    }

    size_t
    SendQueueBacklog() const override
    {
      return 0;
    }

    const llarp::SockAddr&
    GetRemoteEndpoint() const override
    {
      return remoteAddr;
    }

    llarp::RouterContact
    GetRemoteRC() const override
    {
      return remoteRC;
    }

    llarp::ILinkLayer*
    GetLinkLayer() const override
    {
      return linkLayer;
    }

    llarp::runtime::Task<bool>
    RenegotiateSession() override
    {
      co_return true;
    }

    bool
    ShouldPing() const override
    {
      return false;
    }

    llarp::SessionStats
    GetSessionStats() const override
    {
      return {};
    }

    llarp::runtime::Task<void>
    HandlePlaintext() override
    {
      co_return;
    }
  };

  struct StubLinkLayer final : public llarp::ILinkLayer
  {
    std::atomic<size_t> newSessionCalls{0};
    std::mutex mutex;
    std::shared_ptr<StubLinkSession> lastSession;

    StubLinkLayer(
        std::shared_ptr<llarp::KeyManager> km,
        llarp::EventLoop_ptr loop,
        llarp::ILinkEventHandler& ev,
        llarp::runtime::Actor& worker)
        : llarp::ILinkLayer{std::move(km), std::move(loop), ev, worker}
    {}

    void
    RegisterSession(const llarp::RouterID& remote, const std::shared_ptr<llarp::ILinkSession>& s)
    {
      m_AuthedLinks.emplace(remote, s);
    }

    bool
    HasSession(const llarp::RouterID& remote) const
    {
      return m_AuthedLinks.find(remote) != m_AuthedLinks.end();
    }

    void
    ClearPending()
    {
      Lock_t l(m_PendingMutex);
      m_Pending.clear();
    }

    void
    SetRouter(llarp::AbstractRouter* router)
    {
      m_Router = router;
    }

    std::shared_ptr<llarp::ILinkSession>
    NewOutboundSession(const llarp::RouterContact& rc, const llarp::AddressInfo& ai) override
    {
      newSessionCalls.fetch_add(1, std::memory_order_seq_cst);
      auto sess = std::make_shared<StubLinkSession>(rc, this, false);
      sess->remoteAddr = llarp::SockAddr{ai};
      std::scoped_lock lock{mutex};
      lastSession = sess;
      return sess;
    }

    llarp::runtime::Task<void>
    RunRecvLoop() override
    {
      co_return;
    }

    std::string_view
    Name() const override
    {
      return "fake";
    }

    uint16_t
    Rank() const override
    {
      return 0;
    }
  };

  struct FakeRCLookup final : public llarp::I_RCLookupHandler
  {
    std::set<llarp::RouterID> disallowed;
    mutable std::mutex mutex;
    std::vector<llarp::RouterID> requestedRCs;

    bool
    WasRequested(const llarp::RouterID& r) const
    {
      std::scoped_lock lock{mutex};
      for (const auto& req : requestedRCs)
      {
        if (req == r)
          return true;
      }
      return false;
    }

    void
    AddValidRouter(const llarp::RouterID& r) override
    {
      disallowed.erase(r);
    }

    void
    RemoveValidRouter(const llarp::RouterID& r) override
    {
      disallowed.insert(r);
    }

    void
    SetRouterWhitelist(
        const std::vector<llarp::RouterID>&,
        const std::vector<llarp::RouterID>&,
        const std::vector<llarp::RouterID>&) override
    {}

    llarp::runtime::Task<llarp::RCRequestOutcome>
    GetRC(llarp::RouterID r, bool) override
    {
      {
        std::scoped_lock lock{mutex};
        requestedRCs.push_back(r);
      }
      co_return llarp::RCRequestOutcome{std::nullopt, llarp::RCRequestResult::RouterNotFound};
    }

    bool
    PathIsAllowed(const llarp::RouterID& r) const override
    {
      return disallowed.count(r) == 0;
    }

    bool
    SessionIsAllowed(const llarp::RouterID& r) const override
    {
      return disallowed.count(r) == 0;
    }

    bool
    IsGreylisted(const llarp::RouterID&) const override
    {
      return false;
    }

    bool
    IsGreenlisted(const llarp::RouterID&) const override
    {
      return false;
    }

    bool
    IsRegistered(const llarp::RouterID&) const override
    {
      return true;
    }

    llarp::runtime::Task<bool>
    CheckRC(llarp::RouterContact) const override
    {
      co_return true;
    }

    bool
    GetRandomWhitelistRouter(llarp::RouterID&) const override
    {
      return false;
    }

    bool
    CheckRenegotiateValid(llarp::RouterContact, llarp::RouterContact) override
    {
      return true;
    }

    llarp::runtime::Task<void>
    PeriodicUpdate(llarp_time_t) override
    {
      co_return;
    }

    llarp::runtime::Task<void>
    ExploreNetwork() override
    {
      co_return;
    }

    size_t
    NumberOfStrictConnectRouters() const override
    {
      return 0;
    }

    bool
    HaveReceivedWhitelist() const override
    {
      return true;
    }
  };

  struct FakeLinkManager final : public llarp::ILinkManager
  {
    llarp::LinkLayer_ptr link;
    std::set<llarp::RouterID> sessions;
    std::set<llarp::RouterID> outboundSessions;
    llarp::IOutboundSessionMaker* maker = nullptr;

    llarp::LinkLayer_ptr
    GetCompatibleLink(const llarp::RouterContact&) const override
    {
      return link;
    }

    llarp::IOutboundSessionMaker*
    GetSessionMaker() const override
    {
      return maker;
    }

    llarp::runtime::Task<llarp::ILinkSession::DeliveryStatus>
    SendTo(llarp::RouterID, llarp::ILinkSession::Message_t, uint16_t) override
    {
      co_return llarp::ILinkSession::DeliveryStatus::eDeliverySuccess;
    }

    llarp::runtime::Task<bool>
    HasSessionTo(llarp::RouterID r) const override
    {
      co_return sessions.count(r) > 0;
    }

    llarp::runtime::Task<bool>
    HasOutboundSessionTo(llarp::RouterID r) const override
    {
      co_return outboundSessions.count(r) > 0;
    }

    llarp::runtime::Task<std::optional<bool>>
    SessionIsClient(llarp::RouterID) const override
    {
      co_return std::nullopt;
    }

    llarp::runtime::Task<void>
    PumpLinks() override
    {
      co_return;
    }

    void
    AddLink(llarp::LinkLayer_ptr l, bool) override
    {
      link = std::move(l);
    }

    bool
    StartLinks() override
    {
      return true;
    }

    void
    Stop() override
    {}

    llarp::runtime::Task<void>
    PersistSessionUntil(llarp::RouterID, llarp_time_t) override
    {
      co_return;
    }

    llarp::runtime::Task<std::vector<llarp::PeerInfo>>
    GetPeers(bool) const override
    {
      co_return {};
    }

    void
    ForEachInboundLink(std::function<void(llarp::LinkLayer_ptr)>) const override
    {}

    void
    ForEachOutboundLink(std::function<void(llarp::LinkLayer_ptr)>) const override
    {}

    llarp::runtime::Task<void>
    DeregisterPeer(llarp::RouterID) override
    {
      co_return;
    }

    llarp::runtime::Task<size_t>
    NumberOfConnectedRouters() const override
    {
      co_return sessions.size();
    }

    llarp::runtime::Task<size_t>
    NumberOfConnectedClients() const override
    {
      co_return 0;
    }

    size_t
    CachedConnectedRouters() const override
    {
      return sessions.size();
    }

    size_t
    CachedConnectedClients() const override
    {
      return 0;
    }

    llarp::runtime::Task<size_t>
    NumberOfPendingConnections() const override
    {
      co_return 0;
    }

    llarp::runtime::Task<std::optional<llarp::RouterContact>>
    GetRandomConnectedRouter() const override
    {
      co_return std::nullopt;
    }

    llarp::runtime::Task<void>
    CheckPersistingSessions(llarp_time_t) override
    {
      co_return;
    }
  };

  llarp::test::KeyedRC
  MakePublicRelay(uint16_t port)
  {
    auto keyed = llarp::test::MakeKeyedRC();
    llarp::AddressInfo ai;
    ai.dialect = "fake";
    ai.fromSockAddr(llarp::SockAddr{1, 2, 3, 4, llarp::huint16_t{port}});
    ai.rank = 1;
    ai.pubkey = keyed.encryption.toPublic();
    keyed.rc.addrs.push_back(ai);
    REQUIRE(keyed.rc.Sign(keyed.identity));
    return keyed;
  }

  struct OSMFixture
  {
    llarp::test::TestRouter router{std::make_shared<llarp::test::FakeEventLoop>(), true};
    DummyLinkEventHandler events;
    llarp::runtime::Actor workerActor;
    llarp::runtime::Actor osmActor;
    std::shared_ptr<StubLinkLayer> link;
    FakeLinkManager linkManager;
    FakeRCLookup rcLookup;
    llarp::OutboundSessionMaker osm{osmActor};

    OSMFixture()
    {
      workerActor.start("osm-test-w");
      osmActor.start("osm-test");
      link =
          std::make_shared<StubLinkLayer>(router.keyManager(), router.loop(), events, workerActor);
      link->actor().start("osm-fake-link");
      linkManager.AddLink(link, false);
      linkManager.maker = &osm;
      osm.SetOurRouter(llarp::RouterID{router.pubkey()});
      osm.Init(
          &router, &linkManager, &rcLookup, &router.routerProfiling(), router.loop(), workerActor);
    }

    ~OSMFixture()
    {
      osmActor.stop();
      link->actor().stop();
      workerActor.stop();
    }
  };

  struct ManualCoro
  {
    struct promise_type
    {
      std::atomic<bool>* resumed = nullptr;

      ManualCoro
      get_return_object() noexcept
      {
        return ManualCoro{std::coroutine_handle<promise_type>::from_promise(*this)};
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
      {
        if (resumed)
          resumed->store(true, std::memory_order_seq_cst);
      }

      void
      unhandled_exception()
      {
        std::terminate();
      }
    };

    std::coroutine_handle<promise_type> h{};

    explicit ManualCoro(std::coroutine_handle<promise_type> handle) noexcept : h{handle}
    {}
    ManualCoro(const ManualCoro&) = delete;
    ManualCoro&
    operator=(const ManualCoro&) = delete;
    ManualCoro(ManualCoro&&) = delete;
    ManualCoro&
    operator=(ManualCoro&&) = delete;

    ~ManualCoro()
    {
      if (h)
        h.destroy();
    }
  };

  ManualCoro
  MakeManualWaiterCoro(std::atomic<bool>& resumed)
  {
    struct SetFlag
    {
      std::atomic<bool>& flag;
      bool
      await_ready() const noexcept
      {
        return true;
      }
      void
      await_suspend(std::coroutine_handle<>) const noexcept
      {}
      void
      await_resume() const noexcept
      {
        flag.store(true, std::memory_order_seq_cst);
      }
    };
    co_await SetFlag{resumed};
  }
}  // namespace

TEST_CASE_METHOD(
    llarp::test::LlarpTest<>, "Router::StopAsync calls Close off m_LogicActor", "[router][h1]")
{
  auto loop = std::make_shared<ThreadedEventLoop>();
  llarp::test::TestRouter router{std::make_shared<llarp::test::FakeEventLoop>(), true};
  router._loop = loop;
  // Avoid writing nodedb files to the test working directory during AfterStopIssued.
  router._nodedb = std::make_shared<llarp::NodeDB>(router.nodeDBActor);

  auto& logicActor = router.logicActor();
  loop->isOnLogicActor = [&logicActor] { return logicActor.on_actor(); };

  std::promise<void> done;
  loop->spawn([](llarp::test::TestRouter& r, std::promise<void>& d) -> llarp::runtime::Task<void> {
    co_await r.StopAsync();
    d.set_value();
  }(router, done));
  done.get_future().get();

  REQUIRE(loop->stopCalledOnLoopThread.load(std::memory_order_seq_cst));
  REQUIRE_FALSE(loop->stopCalledOnLogicActor.load(std::memory_order_seq_cst));
  REQUIRE_FALSE(logicActor.running());
}

TEST_CASE_METHOD(
    llarp::test::LlarpTest<>,
    "RCLookupHandler::DoLookup defers instead of resuming inline inside await_suspend",
    "[router][h8]")
{
  llarp::test::TestRouter router{std::make_shared<llarp::test::FakeEventLoop>(), true};
  auto& logicActor = router.logicActor();
  auto unknown = llarp::test::MakeKeyedRC().id();

  SECTION("await_suspend returns true before DoLookup resolves the waiter")
  {
    std::atomic<bool> resumed{false};
    auto coro = MakeManualWaiterCoro(resumed);
    llarp::RCLookupHandler::LookupWaiter waiter{
        .owner = router._rcLookupHandler, .router = unknown};

    const bool suspended = llarp::test::run_fn(logicActor, [&] {
      const bool s = waiter.await_suspend(coro.h);
      REQUIRE(s);
      REQUIRE_FALSE(resumed.load(std::memory_order_seq_cst));
      return s;
    });
    REQUIRE(suspended);

    llarp::test::wait_idle(logicActor);
    REQUIRE(resumed.load(std::memory_order_seq_cst));
    REQUIRE(waiter.outcome.result == llarp::RCRequestResult::RouterNotFound);
  }

  SECTION("GetRC completes cleanly when DHT routing table is empty")
  {
    const auto outcome =
        llarp::test::run_on(logicActor, router._rcLookupHandler.GetRC(unknown, true));
    REQUIRE(outcome.result == llarp::RCRequestResult::RouterNotFound);
    REQUIRE_FALSE(outcome.rc.has_value());
  }

  SECTION("Deferred DoLookup resolves waiter with RouterNotFound if logic actor stops")
  {
    std::promise<void> entered;
    auto enteredFut = entered.get_future();
    std::promise<void> release;
    auto releaseFut = release.get_future().share();
    std::atomic<bool> resumed{false};
    auto coro = MakeManualWaiterCoro(resumed);
    llarp::RCLookupHandler::LookupWaiter waiter{
        .owner = router._rcLookupHandler, .router = unknown};

    logicActor.dispatch([&]() -> llarp::runtime::Task<void> {
      REQUIRE(waiter.await_suspend(coro.h));
      entered.set_value();
      releaseFut.wait();
      co_return;
    });
    enteredFut.wait();

    std::thread stopper([&logicActor] { logicActor.stop(); });
    while (logicActor.running())
      std::this_thread::yield();
    std::this_thread::sleep_for(5ms);
    release.set_value();
    stopper.join();

    REQUIRE(resumed.load(std::memory_order_seq_cst));
    REQUIRE(waiter.outcome.result == llarp::RCRequestResult::RouterNotFound);
  }
}

TEST_CASE_METHOD(
    llarp::test::LlarpTest<>,
    "Router::OnSessionRenegotiate closes oldrc owner not newrc",
    "[router][h16]")
{
  llarp::test::TestRouter router{std::make_shared<llarp::test::FakeEventLoop>(), true};
  DummyLinkEventHandler events;
  auto link = std::make_shared<StubLinkLayer>(
      router.keyManager(), router.loop(), events, router.workerActor());
  link->SetRouter(&router);
  auto& linkActor = link->actor();
  linkActor.start("h16-link");
  router.linkManager().AddLink(link, false);

  auto attacker = MakePublicRelay(1091);
  auto victim = MakePublicRelay(1092);
  auto attackerSess = std::make_shared<StubLinkSession>(attacker.rc, link.get(), false);
  auto victimSess = std::make_shared<StubLinkSession>(victim.rc, link.get(), false);
  link->RegisterSession(attacker.id(), attackerSess);
  link->RegisterSession(victim.id(), victimSess);

  auto& evHandler = static_cast<llarp::ILinkEventHandler&>(router);
  llarp::test::run_on(router.logicActor(), evHandler.OnSessionRenegotiate(victim.rc, attacker.rc));

  REQUIRE(attackerSess->closed.load(std::memory_order_seq_cst));
  REQUIRE_FALSE(link->HasSession(attacker.id()));
  REQUIRE_FALSE(victimSess->closed.load(std::memory_order_seq_cst));
  REQUIRE(link->HasSession(victim.id()));

  linkActor.stop();
}

TEST_CASE_METHOD(
    llarp::test::LlarpTest<>,
    "OutboundSessionMaker::ConnectToAllRelays skips relays marked bad for connect",
    "[router][m7]")
{
  OSMFixture fx;
  auto badPeer = MakePublicRelay(1101);
  auto goodPeer = MakePublicRelay(1102);
  fx.router.AddRC(badPeer.rc);
  fx.router.AddRC(goodPeer.rc);

  auto& profiler = fx.router.routerProfiling();
  for (int i = 0; i < llarp::Profiling::profiling_chances; ++i)
    llarp::test::run_on(profiler.Actor(), profiler.MarkConnectTimeout(badPeer.id()));
  REQUIRE(llarp::test::run_on(profiler.Actor(), profiler.IsBadForConnect(badPeer.id())));

  llarp::test::run_on(fx.osmActor, fx.osm.ConnectToAllRelays());
  llarp::test::wait_idle(fx.osmActor);
  llarp::test::wait_idle(fx.osmActor);

  REQUIRE_FALSE(fx.rcLookup.WasRequested(badPeer.id()));
  REQUIRE(fx.rcLookup.WasRequested(goodPeer.id()));
}

TEST_CASE_METHOD(
    llarp::test::LlarpTest<>,
    "OutboundSessionMaker::CreateSessionTo(RouterContact) deduplicates pending session",
    "[router][m8]")
{
  OSMFixture fx;
  auto peer = MakePublicRelay(1111);

  std::promise<llarp::SessionResult> firstRes;
  std::promise<llarp::SessionResult> secondRes;
  auto firstFut = firstRes.get_future();
  auto secondFut = secondRes.get_future();

  llarp::runtime::Actor caller1;
  llarp::runtime::Actor caller2;
  caller1.start("m8-c1");
  caller2.start("m8-c2");

  caller1.dispatch([&]() -> llarp::runtime::Task<void> {
    firstRes.set_value(co_await fx.osm.CreateSessionTo(peer.rc));
  });
  const auto deadline = std::chrono::steady_clock::now() + 2s;
  while (fx.link->newSessionCalls.load(std::memory_order_seq_cst) == 0
         and std::chrono::steady_clock::now() < deadline)
    std::this_thread::sleep_for(1ms);
  REQUIRE(fx.link->newSessionCalls.load(std::memory_order_seq_cst) == 1);

  caller2.dispatch([&]() -> llarp::runtime::Task<void> {
    secondRes.set_value(co_await fx.osm.CreateSessionTo(peer.rc));
  });
  llarp::test::wait_idle(fx.osmActor);
  llarp::test::wait_idle(fx.link->actor());
  REQUIRE(fx.link->newSessionCalls.load(std::memory_order_seq_cst) == 1);

  std::shared_ptr<StubLinkSession> sess;
  {
    std::scoped_lock lock{fx.link->mutex};
    sess = fx.link->lastSession;
  }
  REQUIRE(sess != nullptr);
  REQUIRE(fx.osm.OnSessionEstablished(sess.get()));

  REQUIRE(firstFut.get() == llarp::SessionResult::Establish);
  REQUIRE(secondFut.get() == llarp::SessionResult::Establish);
  caller1.stop();
  caller2.stop();
}

TEST_CASE_METHOD(
    llarp::test::LlarpTest<>,
    "OutboundSessionMaker::FinalizeRequest gates failure telemetry on pending attempt",
    "[router][session-maker]")
{
  OSMFixture fx;
  auto& profiler = fx.router.routerProfiling();
  auto& profilerActor = profiler.Actor();
  auto disallowed = MakePublicRelay(1121);
  fx.rcLookup.RemoveValidRouter(disallowed.id());
  auto inboundSess = std::make_shared<StubLinkSession>(disallowed.rc, fx.link.get(), true);

  // Unsolicited disallowed inbound sessions have no pending outbound attempt; they must not
  // increment connect timeout or unreachable tracking.
  for (int i = 0; i < llarp::Profiling::profiling_chances + 2; ++i)
    REQUIRE_FALSE(fx.osm.OnSessionEstablished(inboundSess.get()));
  llarp::test::wait_idle(fx.osmActor);
  llarp::test::wait_idle(profilerActor);

  REQUIRE_FALSE(llarp::test::run_on(profilerActor, profiler.IsBadForConnect(disallowed.id())));
  REQUIRE(
      llarp::test::run_on(fx.osmActor, fx.osm.TakeExpiredUnreachable(fx.router.Now() + 2h))
          .empty());

  // Genuine outbound timeouts with a pending attempt still record failure telemetry.
  auto failing = MakePublicRelay(1122);
  auto failingSess = std::make_shared<StubLinkSession>(failing.rc, fx.link.get(), false);
  for (int i = 0; i < llarp::Profiling::profiling_chances; ++i)
  {
    llarp::runtime::Actor caller;
    caller.start("osm-fail-caller");
    std::promise<llarp::SessionResult> res;
    auto fut = res.get_future();
    caller.dispatch([&]() -> llarp::runtime::Task<void> {
      res.set_value(co_await fx.osm.CreateSessionTo(failing.rc));
    });
    const auto deadline = std::chrono::steady_clock::now() + 2s;
    while (not llarp::test::run_on(fx.osmActor, fx.osm.HavePendingSessionTo(failing.id()))
           and std::chrono::steady_clock::now() < deadline)
      std::this_thread::sleep_for(1ms);
    fx.osm.OnConnectTimeout(failingSess.get());
    REQUIRE(fut.get() == llarp::SessionResult::Timeout);
    llarp::test::run_fn(fx.link->actor(), [&] { fx.link->ClearPending(); });
    caller.stop();
  }
  llarp::test::wait_idle(profilerActor);
  REQUIRE(llarp::test::run_on(profilerActor, profiler.IsBadForConnect(failing.id())));
  const auto expired =
      llarp::test::run_on(fx.osmActor, fx.osm.TakeExpiredUnreachable(fx.router.Now() + 2h));
  REQUIRE(expired == std::vector<llarp::RouterID>{failing.id()});

  // Establish still records success and clears unreachable state. Re-mark failing unreachable once
  // (below profiling_chances so ShouldConnectTo allows the reconnect) since
  // TakeExpiredUnreachable above consumed the prior mark.
  {
    auto& linkActor = fx.link->actor();
    llarp::test::run_on(profilerActor, profiler.ClearProfile(failing.id()));
    llarp::test::run_fn(linkActor, [&] { fx.link->ClearPending(); });
    {
      llarp::runtime::Actor caller;
      caller.start("osm-remark-caller");
      std::promise<llarp::SessionResult> res;
      auto fut = res.get_future();
      caller.dispatch([&]() -> llarp::runtime::Task<void> {
        res.set_value(co_await fx.osm.CreateSessionTo(failing.rc));
      });
      const auto deadline = std::chrono::steady_clock::now() + 2s;
      while (not llarp::test::run_on(fx.osmActor, fx.osm.HavePendingSessionTo(failing.id()))
             and std::chrono::steady_clock::now() < deadline)
        std::this_thread::sleep_for(1ms);
      fx.osm.OnConnectTimeout(failingSess.get());
      REQUIRE(fut.get() == llarp::SessionResult::Timeout);
      llarp::test::run_fn(linkActor, [&] { fx.link->ClearPending(); });
      caller.stop();
    }
    llarp::runtime::Actor caller;
    caller.start("osm-ok-caller");
    std::promise<llarp::SessionResult> res;
    auto fut = res.get_future();
    caller.dispatch([&]() -> llarp::runtime::Task<void> {
      res.set_value(co_await fx.osm.CreateSessionTo(failing.rc));
    });
    const auto deadline = std::chrono::steady_clock::now() + 2s;
    while (not llarp::test::run_on(fx.osmActor, fx.osm.HavePendingSessionTo(failing.id()))
           and std::chrono::steady_clock::now() < deadline)
      std::this_thread::sleep_for(1ms);
    REQUIRE(fx.osm.OnSessionEstablished(failingSess.get()));
    REQUIRE(fut.get() == llarp::SessionResult::Establish);
    caller.stop();
  }
  llarp::test::wait_idle(fx.osmActor);
  llarp::test::wait_idle(profilerActor);
  REQUIRE(
      llarp::test::run_on(fx.osmActor, fx.osm.TakeExpiredUnreachable(fx.router.Now() + 2h))
          .empty());
}

TEST_CASE_METHOD(
    llarp::test::LlarpTest<>,
    "RoutePoker::DeleteAllRoutes safely clears multiple routes",
    "[router][route-poker]")
{
  llarp::test::TestRouter router{std::make_shared<llarp::test::FakeEventLoop>(), false};
  router.m_Config->network.m_EnableRoutePoker = false;
  auto poker = std::make_shared<llarp::RoutePoker>();
  poker->Start(&router);
  llarp::test::run_on(router.logicActor(), poker->Up());

  for (uint32_t i = 1; i <= 16; ++i)
    poker->AddRoute(llarp::net::ipv4addr_t::from_host(0x0a000000U | i));
  REQUIRE(poker->PokedRouteCount() == 16);

  poker->DeleteAllRoutes();
  REQUIRE(poker->PokedRouteCount() == 0);

  poker->DeleteAllRoutes();
  REQUIRE(poker->PokedRouteCount() == 0);
}

TEST_CASE_METHOD(
    llarp::test::LlarpTest<>,
    "LR_CommitMessage returns to logicActor after PersistSessionUntil before PutTransitHop",
    "[router][path][relay-commit]")
{
  auto loop = std::make_shared<llarp::test::FakeEventLoop>();
  llarp::test::TestRouter router{loop, true};
  // Delegate PersistSessionUntil to LinkManager so it actually hops onto the link
  // layer actor thread, matching production Router::PersistSessionUntil.
  router.delegatePersistSession = true;
  router.pathContext().AllowTransit();

  DummyLinkEventHandler events;
  auto link = std::make_shared<StubLinkLayer>(
      router.keyManager(), router.loop(), events, router.workerActor());
  link->SetRouter(&router);
  auto& linkActor = link->actor();
  linkActor.start("lrcm-link-actor");
  router.linkManager().AddLink(link, true);

  auto downstream = MakePublicRelay(1201);
  auto upstream = MakePublicRelay(1202);
  auto downSess = std::make_shared<StubLinkSession>(downstream.rc, link.get(), true);
  auto upSess = std::make_shared<StubLinkSession>(upstream.rc, link.get(), false);
  link->RegisterSession(downstream.id(), downSess);
  link->RegisterSession(upstream.id(), upSess);

  auto makeCommit = [&](const llarp::RouterID& nextHop, byte_t tag) {
    auto* crypto = llarp::CryptoManager::instance();
    llarp::SecretKey commSec;
    crypto->encryption_keygen(commSec);

    llarp::LR_CommitRecord rec;
    rec.commkey = llarp::seckey_topublic(commSec);
    rec.nextHop = nextHop;
    rec.tunnelNonce.fill(tag);
    rec.txid.Fill(static_cast<byte_t>(tag + 1));
    rec.rxid.Fill(static_cast<byte_t>(tag + 2));
    rec.version = llarp::constants::proto_version;
    rec.lifetime = 10min;

    std::array<llarp::EncryptedFrame, 8> frames{};
    for (auto& f : frames)
      f.Randomize();
    auto buf = std::span<byte_t>(frames[0].data(), frames[0].size())
                   .subspan(llarp::EncryptedFrameOverheadSize);
    llarp::serialize::Encode(buf, rec);
    llarp::SecretKey frameKey;
    crypto->encryption_keygen(frameKey);
    REQUIRE(
        frames[0].EncryptInPlace(
            frameKey, llarp::PubKey{llarp::seckey_topublic(router.encryption())}));

    llarp::LR_CommitMessage msg{std::move(frames)};
    msg.session = downSess.get();
    return msg;
  };

  auto& logicActor = router.logicActor();
  // Establish logicActor as the owner of PathContext::m_TransitPaths (util::NullMutex).
  REQUIRE(
      llarp::test::run_fn(logicActor, [&] { return router.pathContext().CurrentTransitPaths(); })
      == 0);

  // Terminal hop (SendPathConfirm path): nextHop == us.
  auto terminalMsg = makeCommit(llarp::RouterID{router.pubkey()}, 0x10);
  REQUIRE(llarp::test::run_on(logicActor, terminalMsg.HandleMessage(&router)));
  REQUIRE(
      llarp::test::run_fn(logicActor, [&] { return router.pathContext().CurrentTransitPaths(); })
      == 1);

  // Intermediate hop (SendLRCM path): nextHop == upstream.
  auto forwardMsg = makeCommit(upstream.id(), 0x20);
  REQUIRE(llarp::test::run_on(logicActor, forwardMsg.HandleMessage(&router)));
  REQUIRE(
      llarp::test::run_fn(logicActor, [&] { return router.pathContext().CurrentTransitPaths(); })
      == 2);

  link->Stop();
}

TEST_CASE_METHOD(
    llarp::test::LlarpTest<>,
    "ILinkLayer::Stop stops tick repeater and closes sessions without ActorNotRunning",
    "[router][link][shutdown]")
{
  std::mutex logMu;
  std::vector<std::string> errors;
  auto logger = spdlog::default_logger();
  const auto prevLevel = logger->level();
  auto sink = std::make_shared<spdlog::sinks::callback_sink_mt>(
      [&logMu, &errors](const spdlog::details::log_msg& msg) {
        if (msg.level >= spdlog::level::err)
        {
          std::scoped_lock lock{logMu};
          errors.emplace_back(msg.payload.data(), msg.payload.size());
        }
      });
  struct SinkGuard
  {
    std::shared_ptr<spdlog::logger> log;
    spdlog::sink_ptr sink;
    spdlog::level::level_enum prevLevel;
    ~SinkGuard()
    {
      auto& sinks = log->sinks();
      std::erase(sinks, sink);
      log->set_level(prevLevel);
      llarp::log::set_log_level(llarp::log::Level::lvl_info);
    }
  } guard{logger, sink, prevLevel};

  logger->sinks().push_back(sink);
  llarp::log::set_log_level(llarp::log::Level::lvl_error);

  auto evLoop = llarp::EventLoop::create(1, 128);
  std::thread loopThread([evLoop] { evLoop->run(); });
  llarp::test::TestRouter router{std::make_shared<llarp::test::FakeEventLoop>(), true};
  router._loop = evLoop;

  DummyLinkEventHandler events;
  auto link =
      std::make_shared<StubLinkLayer>(router.keyManager(), evLoop, events, router.workerActor());
  link->SetRouter(&router);
  auto peer = MakePublicRelay(1203);
  auto sess = std::make_shared<StubLinkSession>(peer.rc, link.get(), false);
  link->RegisterSession(peer.id(), sess);

  REQUIRE(link->Start());
  // Wait for at least one link tick (100ms) on the link actor thread so NullMutex ownership
  // is established on the actor thread before Stop() runs.
  std::this_thread::sleep_for(120ms);
  link->Stop();

  // Wait past the 100ms link tick interval while the event loop is still running to verify
  // the tick repeater was stopped and does not throw ActorNotRunning.
  std::this_thread::sleep_for(150ms);

  evLoop->stop();
  if (loopThread.joinable())
    loopThread.join();

  CHECK(sess->closed.load(std::memory_order_seq_cst));
  CHECK_FALSE(link->actor().running());
  std::scoped_lock lock{logMu};
  CHECK(errors.empty());
}
