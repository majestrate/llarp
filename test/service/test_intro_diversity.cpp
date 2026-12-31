#include <actor_test_util.hpp>
#include <llarp_test.hpp>
#include <test_router_harness.hpp>

#include <llarp/dht/messages/gotrouter.hpp>
#include <llarp/path/path.hpp>
#include <llarp/path/pathbuilder.hpp>
#include <llarp/routing/path_transfer_message.hpp>
#include <llarp/service/async_key_exchange.hpp>
#include <llarp/service/auth.hpp>
#include <llarp/service/endpoint.hpp>
#include <llarp/service/outbound_context.hpp>
#include <llarp/service/outbound_intro_selector.hpp>
#include <llarp/service/protocol.hpp>
#include <llarp/util/fairness_metrics.hpp>

#include <catch2/catch.hpp>

#include <atomic>
#include <chrono>
#include <map>
#include <memory>
#include <set>
#include <stdexcept>
#include <string>
#include <thread>
#include <unordered_set>
#include <vector>

using namespace std::chrono_literals;

namespace llarp::service
{
  struct EndpointTestPeer
  {
    static bool
    SendQueueEmpty(Endpoint& ep)
    {
      return ep.m_TX.sendQueue.empty();
    }

    static auto
    DrainSendQueue(Endpoint& ep)
    {
      return ep.m_TX.sendQueue.drain();
    }
  };
}  // namespace llarp::service

namespace
{
  struct TestEndpoint final : public llarp::service::Endpoint,
                              public std::enable_shared_from_this<TestEndpoint>
  {
    explicit TestEndpoint(llarp::AbstractRouter* r) : llarp::service::Endpoint{r, nullptr}
    {}

    std::shared_ptr<void>
    GetOwnerSelf() override
    {
      return shared_from_this();
    }

    std::weak_ptr<void>
    GetOwnerWeak() override
    {
      return weak_from_this();
    }

    void
    SendPacketToRemote(std::span<const byte_t>, llarp::service::ProtocolType) override
    {}

    std::string
    GetIfName() const override
    {
      return "testtun0";
    }

    llarp::net::ipv6addr_t
    ObtainIPForAddr(std::variant<llarp::service::Address, llarp::RouterID>) override
    {
      return {};
    }

    std::optional<std::variant<llarp::service::Address, llarp::RouterID>>
    ObtainAddrForIP(llarp::net::ipv6addr_t) const override
    {
      return std::nullopt;
    }

    bool
    HandleInboundPacket(
        const llarp::service::ConvoTag,
        std::span<const byte_t>,
        llarp::service::ProtocolType,
        uint64_t) override
    {
      return true;
    }

    bool
    SupportsV6() const override
    {
      return false;
    }

    llarp_time_t alignmentTimeout = 30s;
    std::function<void()> onPutLookup;

    llarp_time_t
    PathAlignmentTimeout() const override
    {
      return alignmentTimeout;
    }

    void
    PutLookup(llarp::service::IServiceLookup* lookup, uint64_t txid) override
    {
      if (onPutLookup)
        onPutLookup();
      llarp::service::Endpoint::PutLookup(lookup, txid);
    }

    void
    SetAuthPolicy(std::shared_ptr<llarp::service::IAuthPolicy> policy)
    {
      m_Auth.SetPolicy(std::move(policy));
    }

    void
    FlushTrafficNow()
    {
      TriggerTrafficFlush();
    }

    void
    AddRemoteSession(std::shared_ptr<llarp::service::OutboundContext> ctx)
    {
      const auto addr = ctx->Addr();
      m_Sessions.remoteSessions.emplace(addr, std::move(ctx));
    }
  };

  struct ManualAuthPolicy final : public llarp::service::IAuthPolicy
  {
    std::vector<std::pair<llarp::service::ConvoTag, std::coroutine_handle<>>> waiters;
    std::unordered_set<llarp::service::ConvoTag> pending;
    std::atomic<size_t> callCount{0};

    llarp::runtime::Task<llarp::service::AuthResult>
    AuthenticateAsync(std::shared_ptr<llarp::service::ProtocolMessage> msg) override
    {
      callCount.fetch_add(1, std::memory_order_relaxed);
      const auto tag = msg->tag;
      pending.insert(tag);

      struct SuspendAwaiter
      {
        ManualAuthPolicy& policy;
        llarp::service::ConvoTag tag;

        bool
        await_ready() const noexcept
        {
          return false;
        }

        void
        await_suspend(std::coroutine_handle<> h)
        {
          policy.waiters.emplace_back(tag, h);
        }

        void
        await_resume() const noexcept
        {}
      };

      co_await SuspendAwaiter{*this, tag};
      pending.erase(tag);
      co_return llarp::service::AuthResult{llarp::service::AuthResultCode::eAuthAccepted, "OK"};
    }

    bool
    AsyncAuthPending(llarp::service::ConvoTag tag) const override
    {
      return pending.contains(tag);
    }

    void
    ResumeAll(llarp::runtime::Actor& actor)
    {
      llarp::test::run_fn(actor, [this]() {
        auto list = std::move(waiters);
        waiters.clear();
        for (auto& [_, h] : list)
          h.resume();
      });
    }
  };

  llarp::path::Path_ptr
  MakeReadyPath(
      llarp::test::TestRouter& router,
      const std::shared_ptr<llarp::path::PathSet>& owner,
      llarp::runtime::Actor& actor,
      const llarp::test::KeyedRC& hop,
      llarp_time_t now,
      llarp::path::PathRole role = llarp::path::ePathRoleIntro)
  {
    auto path = std::make_shared<llarp::path::Path>(
        std::vector<llarp::RouterContact>{hop.rc}, owner, role, "test-service-path", actor);
    path->buildStarted = now;
    path->intro.router = hop.id();
    llarp::Randomize(path->intro.pathID);
    path->intro.latency = 5ms;
    path->intro.expiresAt = now + 10min;
    path->EnterState(llarp::path::ePathEstablished, now);
    router.AddPeer(hop.rc);
    router.AddRC(hop.rc);
    return path;
  }

  llarp::service::ProtocolFrame
  MakeIntroFrame(
      const llarp::service::Identity& serverIdent,
      const llarp::service::Identity& clientIdent,
      const llarp::service::ConvoTag& convoTag,
      llarp_time_t now)
  {
    llarp::service::ProtocolMessage msg{};
    msg.sender = clientIdent.pub;
    msg.tag = convoTag;
    msg.proto = llarp::service::ProtocolType::Control;
    llarp::Randomize(msg.introReply.router);
    llarp::Randomize(msg.introReply.pathID);
    msg.introReply.expiresAt = now + 10min;

    llarp::service::ProtocolFrame frame{};
    frame.Clear();
    llarp::Randomize(frame.F);
    llarp::Randomize(frame.N);
    llarp::PQPubKey serverPQ{};
    std::ranges::copy(
        std::span{llarp::pq_keypair_to_public(serverIdent.pq), serverPQ.size()}, serverPQ.begin());
    llarp::SharedSecret k{};
    llarp::CryptoManager::instance()->pqe_encrypt(frame.C, k, serverPQ);
    REQUIRE(frame.EncryptAndSign(msg, k, clientIdent));
    return frame;
  }

  struct TestGuardBuilder final : public llarp::path::Builder,
                                  public std::enable_shared_from_this<TestGuardBuilder>
  {
    TestGuardBuilder(
        llarp::AbstractRouter* router, size_t numPaths, size_t hops, llarp::runtime::Actor& actor)
        : llarp::path::Builder{router, numPaths, hops, actor}
    {}

    bool
    ShouldBundleRC() const override
    {
      return false;
    }

    llarp::path::PathSet_ptr
    GetSelf() override
    {
      return shared_from_this();
    }

    std::weak_ptr<llarp::path::PathSet>
    GetWeak() override
    {
      return weak_from_this();
    }

    std::string
    Name() const override
    {
      return "test-guard-builder";
    }

    void
    BlacklistSNode(const llarp::RouterID) override
    {}

    void
    SendPacketToRemote(std::span<const byte_t>, llarp::service::ProtocolType) override
    {}
  };

  llarp::service::IntroSet
  MakeIntroSet(size_t count, llarp_time_t now, std::vector<llarp::RouterID>& outRouters)
  {
    llarp::service::Identity remoteIdent;
    remoteIdent.RegenerateKeys();

    llarp::service::IntroSet introset{};
    introset.addressKeys = remoteIdent.pub;
    introset.timestampSignedAt = now;

    outRouters.clear();
    outRouters.reserve(count);
    for (size_t i = 0; i < count; ++i)
    {
      const auto rc = llarp::test::MakeKeyedRC();
      outRouters.push_back(rc.id());

      llarp::service::Introduction intro{};
      intro.router = rc.id();
      llarp::Randomize(intro.pathID);
      intro.latency = 10ms;
      // Strictly increasing expiry times: previously caused deterministic herding onto the
      // newest intro during OnIntroSetUpdate / ShiftIntroRouter / ShiftIntroduction.
      intro.expiresAt = now + 10min + std::chrono::seconds{static_cast<int64_t>(i * 30)};
      introset.intros.push_back(intro);
    }
    return introset;
  }

  llarp::service::IntroSet
  RefreshIntroSet(const llarp::service::IntroSet& base, llarp_time_t now, llarp_time_t bump)
  {
    llarp::service::IntroSet updated = base;
    updated.timestampSignedAt = now;
    for (auto& intro : updated.intros)
      intro.expiresAt += bump;
    return updated;
  }
}  // namespace

TEST_CASE_METHOD(
    llarp::test::LlarpTest<>,
    "OutboundContext intro selection avoids deterministic herding on IntroSet updates and shifts",
    "[service][fairness][intro]")
{
  llarp::test::TestRouter router;
  auto ep = std::make_shared<TestEndpoint>(&router);
  ep->actor().start("test-ep");

  const auto now = router.Now();
  std::vector<llarp::RouterID> routers;
  const auto introset = MakeIntroSet(6, now, routers);
  const auto updated = RefreshIntroSet(introset, now + 5s, 60s);

  // Simulate 30 concurrent clients refreshing the exact same IntroSet.
  std::map<llarp::RouterID, size_t> afterUpdateCounts;
  for (int i = 0; i < 30; ++i)
  {
    auto ctx = std::make_shared<llarp::service::OutboundContext>(introset, *ep);
    const auto initialRouter = ctx->NextIntro().router;
    REQUIRE(not initialRouter.IsZero());

    // Refreshing the IntroSet must preserve each client's healthy intro router rather than
    // herding all clients onto the single newest introduction.
    ctx->OnIntroSetUpdate(introset.addressKeys.Addr(), updated, routers.front(), 60s, 0);
    REQUIRE(ctx->NextIntro().router == initialRouter);
    ++afterUpdateCounts[ctx->NextIntro().router];
  }

  REQUIRE(afterUpdateCounts.size() >= 4);
  std::vector<double> dist;
  for (const auto& r : routers)
    dist.push_back(static_cast<double>(afterUpdateCounts[r]));
  REQUIRE(llarp::util::JainsFairnessIndex(dist) >= 0.70);

  // Calling ShiftIntroRouter(RouterID{}) repeatedly must distribute across multiple healthy
  // intros rather than deterministically picking the single maximum-expiresAt intro.
  auto shiftCtx = std::make_shared<llarp::service::OutboundContext>(introset, *ep);
  std::set<llarp::RouterID> shiftChoices;
  for (int i = 0; i < 40; ++i)
  {
    shiftCtx->ShiftIntroRouter(llarp::RouterID{});
    shiftChoices.insert(shiftCtx->NextIntro().router);
  }
  REQUIRE(shiftChoices.size() >= 4);

  ep->actor().stop();
}

TEST_CASE_METHOD(
    llarp::test::LlarpTest<>,
    "OutboundContext MarkIntroBad penalizes, avoids, and decays bad introductions",
    "[service][fairness][intro]")
{
  llarp::test::TestRouter router;
  auto ep = std::make_shared<TestEndpoint>(&router);
  ep->actor().start("test-ep");

  const auto t0 = router.Now();
  std::vector<llarp::RouterID> routers;
  const auto introset = MakeIntroSet(4, t0, routers);
  auto ctx = std::make_shared<llarp::service::OutboundContext>(introset, *ep);

  // Mark 3 of the 4 intros bad; the only remaining healthy intro must be selected every time.
  for (size_t i = 0; i < 3; ++i)
    ctx->MarkIntroBad(introset.intros[i], t0);

  REQUIRE(ctx->IsIntroBad(introset.intros[0], t0));
  REQUIRE(ctx->IsIntroBad(introset.intros[1], t0));
  REQUIRE(ctx->IsIntroBad(introset.intros[2], t0));
  REQUIRE_FALSE(ctx->IsIntroBad(introset.intros[3], t0));

  for (int trial = 0; trial < 10; ++trial)
  {
    ctx->ShiftIntroRouter(llarp::RouterID{});
    REQUIRE(ctx->NextIntro() == introset.intros[3]);
  }

  // Escalate strike count on intro[0..2] and mark intro[3] once -> fallback must prefer intro[3]
  // because it has the fewest strikes.
  for (size_t i = 0; i < 3; ++i)
    ctx->MarkIntroBad(introset.intros[i], t0 + 1s);
  ctx->MarkIntroBad(introset.intros[3], t0 + 1s);
  for (int trial = 0; trial < 10; ++trial)
  {
    ctx->ShiftIntroRouter(llarp::RouterID{});
    REQUIRE(ctx->NextIntro() == introset.intros[3]);
  }

  // After 31s from t0+1s, single-strike intro[3] decays while 2-strike intro[0..2] (60s TTL) stay
  // penalized.
  const auto tAfterSingle = t0 + 35s;
  router.fakeLoop->nowMs.store(tAfterSingle.count());
  REQUIRE_FALSE(ctx->IsIntroBad(introset.intros[3], tAfterSingle));
  REQUIRE(ctx->IsIntroBad(introset.intros[0], tAfterSingle));

  // ShiftIntroduction must shift off a bad remoteIntro onto a healthy router once shiftTimeout
  // has elapsed.
  ctx->remoteIntro = introset.intros[0];
  router.fakeLoop->nowMs.store((tAfterSingle + ctx->shiftTimeout + 1s).count());
  // Re-mark intro[0..2] bad at the new time so intro[3] is uniquely healthy.
  const auto tShift = router.Now();
  for (size_t i = 0; i < 3; ++i)
    ctx->MarkIntroBad(introset.intros[i], tShift);
  REQUIRE(ctx->ShiftIntroduction(/*rebuild=*/false));
  REQUIRE(ctx->NextIntro() == introset.intros[3]);

  ep->actor().stop();
}

TEST_CASE_METHOD(
    llarp::test::LlarpTest<>,
    "path::Builder balances first-hop guards across active paths",
    "[path][builder][fairness]")
{
  llarp::test::TestRouter router;
  llarp::runtime::Actor builderActor;
  builderActor.start("test-guard");

  std::vector<llarp::test::KeyedRC> guards;
  for (int i = 0; i < 4; ++i)
  {
    guards.push_back(llarp::test::MakeKeyedRC());
    router.AddPeer(guards.back().rc);
    router.AddRC(guards.back().rc);
  }
  const auto target = llarp::test::MakeKeyedRC();
  router.AddRC(target.rc);

  auto builder = std::make_shared<TestGuardBuilder>(&router, 8, 2, builderActor);
  std::map<llarp::RouterID, size_t> guardUsage;

  // Build 8 paths over 4 guards: least-used selection should yield exact 2/2/2/2 balance (JFI=1).
  for (int i = 0; i < 8; ++i)
  {
    auto hops = llarp::test::run_on(builderActor, builder->GetHopsAlignedToForBuild(target.id()));
    REQUIRE(hops.has_value());
    if (not hops.has_value())
      return;
    const auto& selectedHops = *hops;
    REQUIRE(selectedHops.size() == 2);
    REQUIRE(selectedHops.front().pubkey != target.id());
    ++guardUsage[selectedHops.front().pubkey];

    llarp::test::run_on(builderActor, [&]() -> llarp::runtime::Task<void> {
      auto path = std::make_shared<llarp::path::Path>(
          selectedHops, builder, llarp::path::ePathRoleIntro, "guard-div-path", builderActor);
      path->buildStarted = router.Now();
      path->intro.router = target.id();
      llarp::Randomize(path->intro.pathID);
      path->intro.expiresAt = router.Now() + 10min;
      path->EnterState(llarp::path::ePathEstablished, router.Now());
      builder->AddPath(path);
      co_return;
    }());
  }

  REQUIRE(guardUsage.size() == 4);
  std::vector<double> counts;
  for (const auto& g : guards)
  {
    REQUIRE(guardUsage[g.id()] == 2);
    counts.push_back(static_cast<double>(guardUsage[g.id()]));
  }
  REQUIRE(llarp::util::JainsFairnessIndex(counts) == Approx(1.0));
  REQUIRE(llarp::util::MaxMinRatio(counts) == Approx(1.0));

  builderActor.stop();
}

TEST_CASE_METHOD(
    llarp::test::LlarpTest<>,
    "H13 Endpoint and OutboundContext hold lifetime tokens across async dispatches",
    "[service][lifetime]")
{
  llarp::test::TestRouter router;
  auto ep = std::make_shared<TestEndpoint>(&router);
  ep->LoadKeyFile();
  ep->actor().start("test-ep-h13");

  auto policy = std::make_shared<ManualAuthPolicy>();
  ep->SetAuthPolicy(policy);

  const auto now = router.Now();
  const auto hop1 = llarp::test::MakeKeyedRC();
  const auto hop2 = llarp::test::MakeKeyedRC();
  auto epPath1 = MakeReadyPath(router, ep->GetSelf(), ep->actor(), hop1, now);
  auto epPath2 = MakeReadyPath(router, ep->GetSelf(), ep->actor(), hop2, now);
  llarp::test::run_fn(ep->actor(), [&]() {
    ep->Paths().AddPath(epPath1);
    ep->Paths().AddPath(epPath2);
  });

  // AsyncFrameDecrypt keeps epRef alive while auth is suspended.
  llarp::service::Identity clientIdent;
  clientIdent.RegenerateKeys();
  llarp::service::ConvoTag tag{};
  llarp::Randomize(tag);
  const auto introFrame = MakeIntroFrame(ep->GetIdentity(), clientIdent, tag, now);
  const auto beforeAuthRefs = ep.use_count();
  llarp::test::run_on(
      ep->actor(),
      introFrame.AsyncDecryptAndVerify(
          router.loop(), epPath1, ep->GetIdentity(), ep.get(), false));
  llarp::test::wait_idle(ep->actor());
  llarp::test::wait_idle(ep->actor());
  CHECK(ep.use_count() > beforeAuthRefs);
  policy->ResumeAll(ep->actor());
  llarp::test::wait_idle(ep->actor());

  // OutboundContext::AsyncGenIntro and UpdateIntroSet retain Endpoint self references.
  std::vector<llarp::RouterID> routers;
  auto introset = MakeIntroSet(1, now, routers);
  auto ctx = std::make_shared<llarp::service::OutboundContext>(introset, *ep);
  auto ctxHop = llarp::test::MakeKeyedRC();
  introset.intros[0].router = ctxHop.id();
  ctx->remoteIntro = introset.intros[0];
  auto ctxPath = MakeReadyPath(router, ctx->Paths().GetSelf(), ep->actor(), ctxHop, now);
  llarp::test::run_fn(ep->actor(), [&]() {
    ctx->Paths().AddPath(ctxPath);
    const std::array<byte_t, 4> payload{byte_t{1}, byte_t{2}, byte_t{3}, byte_t{4}};
    const auto refsBeforeGen = ep.use_count();
    ctx->UpdateIntroSet();
    CHECK(ep.use_count() > refsBeforeGen);
    ctx->AsyncGenIntro(payload, llarp::service::ProtocolType::Control);
    CHECK(ep.use_count() > refsBeforeGen);
  });
  llarp::test::wait_idle(ep->actor());

  // HandleGotRouterMessage retains weak/keepalive safely.
  auto got = std::make_shared<llarp::dht::GotRouterMessage>(llarp::dht::Key_t{}, false);
  got->foundRCs.push_back(llarp::test::MakeKeyedRC().rc);
  CHECK(ep->HandleGotRouterMessage(got));
  llarp::test::wait_idle(ep->actor());

  llarp::test::run_fn(ep->actor(), [&]() { ep->Stop(); });
  llarp::test::wait_idle(ep->actor());
  ep->actor().stop();
}

TEST_CASE_METHOD(
    llarp::test::LlarpTest<>,
    "H14 EnsurePathToService lookup join completes when dispatched lookup throws",
    "[service][lookup]")
{
  llarp::test::TestRouter router;
  router.fakeLoop->onSleep = [&](llarp_time_t delay) {
    router.fakeLoop->nowMs.fetch_add(delay.count());
  };
  auto ep = std::make_shared<TestEndpoint>(&router);
  ep->LoadKeyFile();
  ep->actor().start("test-ep-h14");

  const auto now = router.Now();
  const auto hop1 = llarp::test::MakeKeyedRC();
  const auto hop2 = llarp::test::MakeKeyedRC();
  auto path1 = MakeReadyPath(router, ep->GetSelf(), ep->actor(), hop1, now);
  auto path2 = MakeReadyPath(router, ep->GetSelf(), ep->actor(), hop2, now);
  llarp::test::run_fn(ep->actor(), [&]() {
    ep->Paths().AddPath(path1);
    ep->Paths().AddPath(path2);
  });

  std::atomic<size_t> lookupAttempts{0};
  ep->onPutLookup = [&]() {
    lookupAttempts.fetch_add(1, std::memory_order_relaxed);
    throw std::runtime_error{"simulated lookup dispatch failure"};
  };

  llarp::service::Identity remoteIdent;
  remoteIdent.RegenerateKeys();
  const auto remote = remoteIdent.pub.Addr();
  ep->MarkAddressOutbound(remote);

  auto* ctx = llarp::test::run_on(ep->actor(), ep->EnsurePathToService(remote, 100ms));
  CHECK(ctx == nullptr);
  CHECK(lookupAttempts.load(std::memory_order_relaxed) > 0);

  ep->actor().stop();
}

TEST_CASE_METHOD(
    llarp::test::LlarpTest<>,
    "H15 AsyncSendAuth reuses pending or cached auth and serves concurrent callers",
    "[service][auth]")
{
  llarp::test::TestRouter router;
  auto ep = std::make_shared<TestEndpoint>(&router);
  ep->LoadKeyFile();
  ep->actor().start("test-ep-h15");

  const auto now = router.Now();
  std::vector<llarp::RouterID> routers;
  auto introset = MakeIntroSet(1, now, routers);
  auto hop = llarp::test::MakeKeyedRC();
  introset.intros[0].router = hop.id();
  auto ctx = std::make_shared<llarp::service::OutboundContext>(introset, *ep);
  ctx->remoteIntro = introset.intros[0];
  auto path = MakeReadyPath(router, ctx->Paths().GetSelf(), ep->actor(), hop, now);
  llarp::test::run_fn(ep->actor(), [&]() {
    ctx->Paths().AddPath(path);
    ep->SetAuthInfoForEndpoint(ctx->Addr(), llarp::service::AuthInfo{"secret"});
    // Simulate KeepAlive initiating auth before map_exit calls AsyncSendAuth.
    ctx->KeepAlive();
  });
  llarp::test::wait_idle(ep->actor());

  std::optional<llarp::service::AuthResult> res1;
  std::optional<llarp::service::AuthResult> res2;
  llarp::test::run_fn(ep->actor(), [&]() {
    auto launch = [&](std::optional<llarp::service::AuthResult>& out) {
      ep->actor().dispatch([ctx, &out]() -> llarp::runtime::Task<void> {
        out = co_await ctx->AsyncSendAuth();
      });
    };
    launch(res1);
    launch(res2);
  });
  CHECK_FALSE(res1.has_value());
  CHECK_FALSE(res2.has_value());

  llarp::test::run_fn(ep->actor(), [&]() {
    ctx->ResolveAuth(
        llarp::service::AuthResult{llarp::service::AuthResultCode::eAuthAccepted, "welcome"});
  });
  REQUIRE(res1.has_value());
  REQUIRE(res2.has_value());
  CHECK(res1->code == llarp::service::AuthResultCode::eAuthAccepted);
  CHECK(res1->reason == "welcome");
  CHECK(res2->code == llarp::service::AuthResultCode::eAuthAccepted);
  CHECK(res2->reason == "welcome");

  // Subsequent caller returns cached outcome immediately.
  const auto cached = llarp::test::run_on(ep->actor(), ctx->AsyncSendAuth());
  CHECK(cached.code == llarp::service::AuthResultCode::eAuthAccepted);
  CHECK(cached.reason == "welcome");

  // Cached rejection is also returned immediately without hanging.
  auto ctxRej = std::make_shared<llarp::service::OutboundContext>(introset, *ep);
  llarp::test::run_fn(ep->actor(), [&]() {
    ctxRej->ResolveAuth(
        llarp::service::AuthResult{llarp::service::AuthResultCode::eAuthRejected, "denied"});
  });
  const auto cachedRej = llarp::test::run_on(ep->actor(), ctxRej->AsyncSendAuth());
  CHECK(cachedRej.code == llarp::service::AuthResultCode::eAuthRejected);
  CHECK(cachedRej.reason == "denied");

  // If an intro was already generated without auth, AsyncSendAuth fails instead of hanging.
  auto ctxNoAuth = std::make_shared<llarp::service::OutboundContext>(introset, *ep);
  ctxNoAuth->remoteIntro = introset.intros[0];
  auto path2 = MakeReadyPath(router, ctxNoAuth->Paths().GetSelf(), ep->actor(), hop, now);
  llarp::test::run_fn(ep->actor(), [&]() {
    ctxNoAuth->Paths().AddPath(path2);
    const std::array<byte_t, 4> payload{byte_t{9}, byte_t{8}, byte_t{7}, byte_t{6}};
    ctxNoAuth->AsyncGenIntro(payload, llarp::service::ProtocolType::Control);
  });
  const auto failed = llarp::test::run_on(ep->actor(), ctxNoAuth->AsyncSendAuth());
  CHECK(failed.code == llarp::service::AuthResultCode::eAuthFailed);
  llarp::test::wait_idle(ep->actor());

  ep->actor().stop();
}

TEST_CASE_METHOD(
    llarp::test::LlarpTest<>,
    "H19 Endpoint rejects zero intro tag and enforces single in-flight auth and atomic insert",
    "[service][auth][protocol]")
{
  llarp::test::TestRouter router;
  auto ep = std::make_shared<TestEndpoint>(&router);
  ep->LoadKeyFile();
  ep->actor().start("test-ep-h19");

  auto policy = std::make_shared<ManualAuthPolicy>();
  ep->SetAuthPolicy(policy);

  const auto now = router.Now();
  const auto hop = llarp::test::MakeKeyedRC();
  auto path = MakeReadyPath(router, ep->GetSelf(), ep->actor(), hop, now);
  llarp::service::Identity clientIdent;
  clientIdent.RegenerateKeys();

  llarp::service::ConvoTag zeroTag{};
  zeroTag.Zero();
  CHECK_FALSE(ep->BeginIntroAuth(zeroTag));

  // Zero convo tag intro frame must be rejected before invoking auth policy.
  const auto zeroFrame = MakeIntroFrame(ep->GetIdentity(), clientIdent, zeroTag, now);
  llarp::test::run_on(
      ep->actor(),
      zeroFrame.AsyncDecryptAndVerify(router.loop(), path, ep->GetIdentity(), ep.get(), false));
  llarp::test::wait_idle(router.workerActor());
  llarp::test::wait_idle(ep->actor());
  CHECK(policy->callCount.load(std::memory_order_relaxed) == 0);

  // Two intro frames with the same tag must invoke auth policy only once while in flight.
  llarp::service::ConvoTag tag{};
  llarp::Randomize(tag);
  const auto frame = MakeIntroFrame(ep->GetIdentity(), clientIdent, tag, now);
  llarp::test::run_on(
      ep->actor(),
      frame.AsyncDecryptAndVerify(router.loop(), path, ep->GetIdentity(), ep.get(), false));
  llarp::test::wait_idle(router.workerActor());
  llarp::test::wait_idle(ep->actor());
  llarp::test::run_on(
      ep->actor(),
      frame.AsyncDecryptAndVerify(router.loop(), path, ep->GetIdentity(), ep.get(), false));
  llarp::test::wait_idle(router.workerActor());
  llarp::test::wait_idle(ep->actor());
  CHECK(policy->callCount.load(std::memory_order_relaxed) == 1);
  CHECK_FALSE(llarp::test::run_fn(ep->actor(), [&]() { return ep->BeginIntroAuth(tag); }));

  // InsertSessionIfAbsent commits atomically and does not overwrite an existing session.
  llarp::service::Introduction intro1{};
  llarp::Randomize(intro1.router);
  llarp::Randomize(intro1.pathID);
  llarp::SharedSecret key1{};
  llarp::Randomize(key1);
  llarp::service::Introduction intro2{};
  llarp::Randomize(intro2.router);
  llarp::Randomize(intro2.pathID);
  llarp::SharedSecret key2{};
  llarp::Randomize(key2);

  llarp::test::run_fn(ep->actor(), [&]() {
    CHECK(ep->InsertSessionIfAbsent(tag, clientIdent.pub, true, intro1, key1));
    CHECK_FALSE(ep->InsertSessionIfAbsent(tag, clientIdent.pub, false, intro2, key2));
  });

  // Resuming the suspended auth must not overwrite the session and must release in-flight state.
  policy->ResumeAll(ep->actor());
  llarp::test::wait_idle(ep->actor());

  llarp::service::Introduction gotIntro{};
  llarp::SharedSecret gotKey{};
  llarp::test::run_fn(ep->actor(), [&]() {
    REQUIRE(ep->GetReplyIntroFor(tag, gotIntro));
    REQUIRE(ep->GetCachedSessionKeyFor(tag, gotKey));
    CHECK(gotIntro == intro1);
    CHECK(gotKey == key1);
    ep->RemoveConvoTag(tag);
    CHECK(ep->BeginIntroAuth(tag));
    ep->EndIntroAuth(tag);
  });

  ep->actor().stop();
}

TEST_CASE_METHOD(
    llarp::test::LlarpTest<>,
    "H20 HandleStoppedHiddenServiceFrame only resets matching convo tag without erasing sessions",
    "[service][outbound]")
{
  llarp::test::TestRouter router;
  auto ep = std::make_shared<TestEndpoint>(&router);
  ep->LoadKeyFile();
  ep->actor().start("test-ep-h20");

  const auto now = router.Now();
  std::vector<llarp::RouterID> routers;
  const auto introset = MakeIntroSet(1, now, routers);
  auto ctx = std::make_shared<llarp::service::OutboundContext>(introset, *ep);
  REQUIRE(ctx->Stop());

  const auto hop = llarp::test::MakeKeyedRC();
  auto path = MakeReadyPath(router, ep->GetSelf(), ep->actor(), hop, now);

  llarp::service::Identity peerIdent;
  peerIdent.RegenerateKeys();
  llarp::service::ConvoTag unrelatedTag{};
  llarp::Randomize(unrelatedTag);
  llarp::SharedSecret key{};
  llarp::Randomize(key);
  llarp::service::Introduction intro{};
  llarp::Randomize(intro.router);
  llarp::Randomize(intro.pathID);

  llarp::test::run_fn(ep->actor(), [&]() {
    REQUIRE(ep->InsertSessionIfAbsent(unrelatedTag, peerIdent.pub, true, intro, key));
    REQUIRE(ep->InsertSessionIfAbsent(ctx->currentConvoTag, peerIdent.pub, false, intro, key));
  });

  // Non-matching tag must neither send a reset nor erase any session.
  llarp::service::ProtocolFrame wrongFrame{};
  wrongFrame.Clear();
  wrongFrame.R = 0;
  wrongFrame.T = unrelatedTag;
  llarp::Randomize(wrongFrame.F);
  CHECK(llarp::test::run_fn(ep->actor(), [&]() {
    return ctx->HandlePathHiddenServiceFrameFast(path, std::move(wrongFrame));
  }));
  CHECK(llarp::service::EndpointTestPeer::SendQueueEmpty(*ep));
  CHECK(ep->HasConvoTag(unrelatedTag));
  CHECK(ep->HasConvoTag(ctx->currentConvoTag));

  // Matching currentConvoTag sends a signed R=1 reset without erasing either session.
  llarp::service::ProtocolFrame matchFrame{};
  matchFrame.Clear();
  matchFrame.R = 0;
  matchFrame.T = ctx->currentConvoTag;
  llarp::Randomize(matchFrame.F);
  CHECK(llarp::test::run_fn(ep->actor(), [&]() {
    return ctx->HandlePathHiddenServiceFrameFast(path, std::move(matchFrame));
  }));
  auto sent = llarp::service::EndpointTestPeer::DrainSendQueue(*ep);
  REQUIRE(sent.size() == 1);
  CHECK(sent[0].first->T.R == 1);
  CHECK(sent[0].first->T.T == ctx->currentConvoTag);
  CHECK(sent[0].first->T.Verify(ep->GetIdentity().pub));
  CHECK(ep->HasConvoTag(unrelatedTag));
  CHECK(ep->HasConvoTag(ctx->currentConvoTag));

  ep->actor().stop();
}

TEST_CASE_METHOD(
    llarp::test::LlarpTest<>,
    "M12 OutboundContext updates inbound traffic timestamps only after verified decrypt",
    "[service][outbound]")
{
  llarp::test::TestRouter router;
  auto ep = std::make_shared<TestEndpoint>(&router);
  ep->LoadKeyFile();
  ep->actor().start("test-ep-m12");

  const auto now = router.Now();
  std::vector<llarp::RouterID> routers;
  auto introset = MakeIntroSet(1, now, routers);
  llarp::service::Identity remoteIdent;
  remoteIdent.RegenerateKeys();
  introset.addressKeys = remoteIdent.pub;
  auto ctx = std::make_shared<llarp::service::OutboundContext>(introset, *ep);
  const auto hop = llarp::test::MakeKeyedRC();
  auto path = MakeReadyPath(router, ep->GetSelf(), ep->actor(), hop, now);

  llarp::SharedSecret sessionKey{};
  llarp::Randomize(sessionKey);
  llarp::service::Introduction intro{};
  llarp::Randomize(intro.router);
  llarp::Randomize(intro.pathID);
  llarp::test::run_fn(ep->actor(), [&]() {
    ep->AddRemoteSession(ctx);
    REQUIRE(
        ep->InsertSessionIfAbsent(ctx->currentConvoTag, remoteIdent.pub, false, intro, sessionKey));
  });

  // Forged R=0 frame on fast path and slow path must not update inbound traffic state.
  llarp::service::ProtocolFrame forged{};
  forged.Clear();
  forged.T = ctx->currentConvoTag;
  llarp::Randomize(forged.F);
  llarp::Randomize(forged.N);
  llarp::service::ProtocolFrame forgedReset = forged;
  llarp::test::run_fn(
      ep->actor(), [&]() { ctx->HandlePathHiddenServiceFrameFast(path, std::move(forged)); });
  llarp::test::wait_idle(ep->actor());
  CHECK_FALSE(ctx->ShouldKeepAlive(now + ctx->sendTimeout));

  // Forged R=1 frame must not update inbound traffic state either.
  forgedReset.R = 1;
  llarp::test::run_on(ep->actor(), ctx->HandleHiddenServiceFrame(path, forgedReset));
  CHECK_FALSE(ctx->ShouldKeepAlive(now + ctx->sendTimeout));

  // Valid signed and encrypted R=0 frame updates inbound traffic state.
  llarp::service::ProtocolMessage validMsg{};
  validMsg.sender = remoteIdent.pub;
  validMsg.tag = ctx->currentConvoTag;
  validMsg.proto = llarp::service::ProtocolType::Control;
  validMsg.introReply = intro;
  llarp::service::ProtocolFrame validFrame{};
  validFrame.Clear();
  validFrame.T = ctx->currentConvoTag;
  llarp::Randomize(validFrame.F);
  llarp::Randomize(validFrame.N);
  REQUIRE(validFrame.EncryptAndSign(validMsg, sessionKey, remoteIdent));
  llarp::test::run_on(ep->actor(), ctx->HandleHiddenServiceFrame(path, validFrame));
  llarp::test::wait_idle(ep->actor());
  CHECK(ctx->ShouldKeepAlive(now + ctx->sendTimeout));

  ep->actor().stop();
}

TEST_CASE_METHOD(
    llarp::test::LlarpTest<>,
    "M13 forged frame on active session drops without deleting session or sending reset",
    "[service][security]")
{
  llarp::test::TestRouter router;
  auto ep = std::make_shared<TestEndpoint>(&router);
  ep->LoadKeyFile();
  ep->actor().start("test-ep-m13");

  const auto now = router.Now();
  std::vector<llarp::RouterID> routers;
  auto introset = MakeIntroSet(1, now, routers);
  llarp::service::Identity remoteIdent;
  remoteIdent.RegenerateKeys();
  introset.addressKeys = remoteIdent.pub;
  auto ctx = std::make_shared<llarp::service::OutboundContext>(introset, *ep);
  const auto hop = llarp::test::MakeKeyedRC();
  auto path = MakeReadyPath(router, ep->GetSelf(), ep->actor(), hop, now);

  llarp::SharedSecret sessionKey{};
  llarp::Randomize(sessionKey);
  llarp::service::Introduction intro{};
  llarp::Randomize(intro.router);
  llarp::Randomize(intro.pathID);
  llarp::test::run_fn(ep->actor(), [&]() {
    REQUIRE(ep->InsertSessionIfAbsent(ctx->currentConvoTag, remoteIdent.pub, false, intro, sessionKey));
  });

  // Forged frame for an active session must drop without deleting session or emitting R=1.
  llarp::service::ProtocolFrame forged{};
  forged.Clear();
  forged.T = ctx->currentConvoTag;
  llarp::Randomize(forged.F);
  llarp::Randomize(forged.N);
  llarp::test::run_on(ep->actor(), ep->HandleHiddenServiceFrame(path, forged));
  llarp::test::run_on(ep->actor(), ctx->HandleHiddenServiceFrame(path, forged));
  CHECK(ep->HasConvoTag(ctx->currentConvoTag));
  CHECK(llarp::service::EndpointTestPeer::SendQueueEmpty(*ep));

  // Genuinely unknown non-zero tag still emits an R=1 reset frame.
  llarp::service::ProtocolFrame unknown{};
  unknown.Clear();
  llarp::Randomize(unknown.T);
  llarp::Randomize(unknown.F);
  llarp::test::run_on(ep->actor(), ep->HandleHiddenServiceFrame(path, unknown));
  auto resets = llarp::service::EndpointTestPeer::DrainSendQueue(*ep);
  REQUIRE(resets.size() == 1);
  CHECK(resets[0].first->T.R == 1);
  CHECK(resets[0].first->T.T == unknown.T);

  // Active tag missing its cached key must not be deleted or reset by TryFastHiddenServiceFrame.
  llarp::service::ConvoTag incompleteTag{};
  llarp::Randomize(incompleteTag);
  llarp::test::run_fn(ep->actor(), [&]() {
    ep->PutSenderFor(incompleteTag, remoteIdent.pub, false);
    llarp::service::ProtocolFrame pendingFrame{};
    pendingFrame.Clear();
    pendingFrame.T = incompleteTag;
    llarp::Randomize(pendingFrame.F);
    CHECK(ep->TryFastHiddenServiceFrame(path, pendingFrame));
  });
  CHECK(ep->HasConvoTag(incompleteTag));
  CHECK(llarp::service::EndpointTestPeer::SendQueueEmpty(*ep));

  ep->actor().stop();
}

TEST_CASE_METHOD(
    llarp::test::LlarpTest<>,
    "M14 FlushPendingTraffic keeps queued packets on transient path miss",
    "[service][inbound]")
{
  llarp::test::TestRouter router;
  std::atomic<size_t> sentCount{0};
  router.onQueue = [&](const llarp::RouterID&, const llarp::ILinkMessage&) {
    sentCount.fetch_add(1, std::memory_order_relaxed);
    return true;
  };

  auto ep = std::make_shared<TestEndpoint>(&router);
  ep->LoadKeyFile();
  ep->actor().start("test-ep-m14");

  const auto now = router.Now();
  const auto hop = llarp::test::MakeKeyedRC();
  router.AddPeer(hop.rc);
  router.AddRC(hop.rc);

  llarp::service::Identity clientIdent;
  clientIdent.RegenerateKeys();
  llarp::service::ConvoTag tag{};
  llarp::Randomize(tag);
  llarp::SharedSecret sessionKey{};
  llarp::Randomize(sessionKey);
  llarp::service::Introduction replyIntro{};
  replyIntro.router = hop.id();
  llarp::Randomize(replyIntro.pathID);
  replyIntro.expiresAt = now + 10min;

  const std::array<byte_t, 4> payload{byte_t{0xde}, byte_t{0xad}, byte_t{0xbe}, byte_t{0xef}};
  llarp::test::run_fn(ep->actor(), [&]() {
    REQUIRE(ep->InsertSessionIfAbsent(tag, clientIdent.pub, true, replyIntro, sessionKey));
    REQUIRE(ep->SendToOrQueue(clientIdent.pub.Addr(), payload, llarp::service::ProtocolType::Control));
  });
  llarp::test::wait_idle(ep->actor());
  llarp::test::wait_idle(ep->actor());
  CHECK(sentCount.load(std::memory_order_relaxed) == 0);

  // Now provide a ready path for replyIntro.router and flush again; queued packet must be sent.
  auto path = MakeReadyPath(router, ep->GetSelf(), ep->actor(), hop, now);
  llarp::test::run_fn(ep->actor(), [&]() {
    ep->Paths().AddPath(path);
    ep->FlushTrafficNow();
  });
  const auto waitStart = std::chrono::steady_clock::now();
  while (sentCount.load(std::memory_order_relaxed) == 0
         and std::chrono::steady_clock::now() - waitStart < 500ms)
  {
    llarp::test::wait_idle(ep->actor());
    std::this_thread::sleep_for(1ms);
  }
  CHECK(sentCount.load(std::memory_order_relaxed) > 0);

  ep->actor().stop();
}

TEST_CASE_METHOD(
    llarp::test::LlarpTest<>,
    "M15 AsyncKeyExchange::EncryptAsync returns nullptr when KeyExchange fails",
    "[service][crypto]")
{
  llarp::test::TestRouter router;
  auto ep = std::make_shared<TestEndpoint>(&router);
  ep->LoadKeyFile();
  ep->actor().start("test-ep-m15");

  llarp::service::Identity localIdent;
  localIdent.RegenerateKeys();
  llarp::service::Identity remoteIdent;
  remoteIdent.RegenerateKeys();
  llarp::service::ServiceInfo badRemote = remoteIdent.pub;
  REQUIRE(badRemote.Update(llarp::PubKey{remoteIdent.pub.Addr().as_array()}, llarp::PubKey{}));

  llarp::PQPubKey pqPub{};
  std::ranges::copy(
      std::span{llarp::pq_keypair_to_public(remoteIdent.pq), pqPub.size()}, pqPub.begin());
  llarp::service::Introduction intro{};
  llarp::Randomize(intro.router);
  llarp::Randomize(intro.pathID);
  llarp::service::ConvoTag tag{};
  llarp::Randomize(tag);

  auto ex = std::make_shared<llarp::service::AsyncKeyExchange>(
      router.loop(),
      badRemote,
      localIdent,
      pqPub,
      intro,
      ep.get(),
      tag,
      llarp::service::ProtocolType::Control);
  auto frame = std::make_shared<llarp::service::ProtocolFrame>();
  frame->Clear();

  auto result = llarp::test::run_on(ep->actor(), ex->EncryptAsync(&router, frame));
  CHECK(result == nullptr);
  CHECK_FALSE(ep->HasConvoTag(tag));

  ep->actor().stop();
}

TEST_CASE_METHOD(
    llarp::test::LlarpTest<>,
    "M17 HandlePathDataDrop preserves markedBad when remote intro is unexpired",
    "[service][outbound]")
{
  llarp::test::TestRouter router;
  auto ep = std::make_shared<TestEndpoint>(&router);
  ep->LoadKeyFile();
  ep->actor().start("test-ep-m17");

  const auto now = router.Now();
  std::vector<llarp::RouterID> routers;
  auto introset = MakeIntroSet(1, now, routers);
  const auto hop = llarp::test::MakeKeyedRC();
  introset.intros[0].router = hop.id();
  introset.intros[0].expiresAt = now + 10min;
  auto ctx = std::make_shared<llarp::service::OutboundContext>(introset, *ep);
  ctx->remoteIntro = introset.intros[0];
  ctx->markedBad = true;

  auto path = MakeReadyPath(router, ctx->Paths().GetSelf(), ep->actor(), hop, now);
  CHECK(ctx->HandlePathDataDrop(path, ctx->remoteIntro.pathID, 42));
  CHECK(ctx->markedBad);

  ep->actor().stop();
}

TEST_CASE_METHOD(
    llarp::test::LlarpTest<>,
    "HandleDataMessage drops unknown tags and uses session inbound flag",
    "[service][security]")
{
  llarp::test::TestRouter router;
  auto ep = std::make_shared<TestEndpoint>(&router);
  ep->LoadKeyFile();
  ep->actor().start("test-ep-data-msg");

  const auto now = router.Now();
  const auto hop = llarp::test::MakeKeyedRC();
  auto path = MakeReadyPath(router, ep->GetSelf(), ep->actor(), hop, now);

  llarp::service::Identity peerIdent;
  peerIdent.RegenerateKeys();
  llarp::service::ConvoTag inboundTag{};
  llarp::Randomize(inboundTag);
  llarp::service::ConvoTag outboundTag{};
  llarp::Randomize(outboundTag);
  llarp::service::ConvoTag unknownTag{};
  llarp::Randomize(unknownTag);
  llarp::SharedSecret key{};
  llarp::Randomize(key);

  llarp::service::Introduction initialIntro{};
  llarp::Randomize(initialIntro.router);
  llarp::Randomize(initialIntro.pathID);
  llarp::service::Introduction msgIntro{};
  llarp::Randomize(msgIntro.router);
  llarp::Randomize(msgIntro.pathID);
  llarp::PathID_t fromPathID{};
  llarp::Randomize(fromPathID);

  llarp::test::run_fn(ep->actor(), [&]() {
    REQUIRE(ep->InsertSessionIfAbsent(inboundTag, peerIdent.pub, true, initialIntro, key));
    REQUIRE(ep->InsertSessionIfAbsent(outboundTag, peerIdent.pub, false, initialIntro, key));

    auto unknownMsg = std::make_shared<llarp::service::ProtocolMessage>(unknownTag);
    unknownMsg->sender = peerIdent.pub;
    unknownMsg->proto = llarp::service::ProtocolType::Control;
    unknownMsg->introReply = msgIntro;
    CHECK_FALSE(ep->HandleDataMessage(path, fromPathID, unknownMsg));
    CHECK_FALSE(ep->HasConvoTag(unknownTag));

    // Even though an inbound convo exists for peerIdent, outboundTag must use its own
    // inbound=false flag and store msg->introReply rather than fromPathID / path->Endpoint().
    auto outboundMsg = std::make_shared<llarp::service::ProtocolMessage>(outboundTag);
    outboundMsg->sender = peerIdent.pub;
    outboundMsg->proto = llarp::service::ProtocolType::Control;
    outboundMsg->introReply = msgIntro;
    CHECK(ep->HandleDataMessage(path, fromPathID, outboundMsg));
    llarp::service::Introduction stored{};
    REQUIRE(ep->GetReplyIntroFor(outboundTag, stored));
    CHECK(stored == msgIntro);
  });

  ep->actor().stop();
}

TEST_CASE_METHOD(
    llarp::test::LlarpTest<>,
    "OutboundContext ignores auth resolution for mismatched tag or non-Auth R=0 frames",
    "[service][auth]")
{
  llarp::test::TestRouter router;
  auto ep = std::make_shared<TestEndpoint>(&router);
  ep->LoadKeyFile();
  ep->actor().start("test-ep-auth-guard");

  const auto now = router.Now();
  std::vector<llarp::RouterID> routers;
  auto introset = MakeIntroSet(1, now, routers);
  llarp::service::Identity remoteIdent;
  remoteIdent.RegenerateKeys();
  introset.addressKeys = remoteIdent.pub;
  std::ranges::copy(
      std::span{llarp::pq_keypair_to_public(remoteIdent.pq), introset.sntrupKey.size()},
      introset.sntrupKey.begin());
  auto hop = llarp::test::MakeKeyedRC();
  introset.intros[0].router = hop.id();
  auto ctx = std::make_shared<llarp::service::OutboundContext>(introset, *ep);
  ctx->remoteIntro = introset.intros[0];
  auto path = MakeReadyPath(router, ctx->Paths().GetSelf(), ep->actor(), hop, now);

  llarp::SharedSecret key{};
  llarp::Randomize(key);
  llarp::service::ConvoTag otherTag{};
  llarp::Randomize(otherTag);
  llarp::service::Introduction intro{};
  llarp::Randomize(intro.router);
  llarp::Randomize(intro.pathID);

  std::optional<llarp::service::AuthResult> authOutcome;
  llarp::test::run_fn(ep->actor(), [&]() {
    ctx->Paths().AddPath(path);
    REQUIRE(ep->InsertSessionIfAbsent(ctx->currentConvoTag, remoteIdent.pub, false, intro, key));
    REQUIRE(ep->InsertSessionIfAbsent(otherTag, remoteIdent.pub, false, intro, key));
    ep->SetAuthInfoForEndpoint(ctx->Addr(), llarp::service::AuthInfo{"token"});
    ep->actor().dispatch([ctx, &authOutcome]() -> llarp::runtime::Task<void> {
      authOutcome = co_await ctx->AsyncSendAuth();
    });
  });
  // Wait for AsyncKeyExchange::EncryptAsync to finish installing the derived session key.
  llarp::test::wait_idle(ep->actor());
  llarp::test::run_fn(
      ep->actor(), [&]() { REQUIRE(ep->GetCachedSessionKeyFor(ctx->currentConvoTag, key)); });

  // Valid signed R=1 reset on a different tag must not resolve auth for currentConvoTag.
  llarp::service::ProtocolFrame otherReset{};
  otherReset.Clear();
  otherReset.R = 1;
  otherReset.T = otherTag;
  llarp::Randomize(otherReset.F);
  REQUIRE(otherReset.Sign(remoteIdent));
  llarp::test::run_on(ep->actor(), ctx->HandleHiddenServiceFrame(path, otherReset));
  CHECK_FALSE(ep->HasConvoTag(otherTag));
  CHECK_FALSE(authOutcome.has_value());

  // Valid R=0 Control frame on currentConvoTag must not resolve auth either.
  llarp::service::ProtocolMessage ctrlMsg{};
  ctrlMsg.sender = remoteIdent.pub;
  ctrlMsg.tag = ctx->currentConvoTag;
  ctrlMsg.proto = llarp::service::ProtocolType::Control;
  ctrlMsg.introReply = intro;
  llarp::service::ProtocolFrame ctrlFrame{};
  ctrlFrame.Clear();
  ctrlFrame.T = ctx->currentConvoTag;
  llarp::Randomize(ctrlFrame.F);
  llarp::Randomize(ctrlFrame.N);
  REQUIRE(ctrlFrame.EncryptAndSign(ctrlMsg, key, remoteIdent));
  llarp::test::run_on(ep->actor(), ctx->HandleHiddenServiceFrame(path, ctrlFrame));
  CHECK(ctx->ShouldKeepAlive(now + ctx->sendTimeout));
  CHECK_FALSE(authOutcome.has_value());

  // Valid R=0 Auth frame on currentConvoTag resolves auth cleanly.
  llarp::service::ProtocolMessage authMsg = ctrlMsg;
  authMsg.proto = llarp::service::ProtocolType::Auth;
  authMsg.PutBuffer(std::span<const byte_t>{reinterpret_cast<const byte_t*>("OKAY"), 4});
  llarp::service::ProtocolFrame authFrame{};
  authFrame.Clear();
  authFrame.T = ctx->currentConvoTag;
  llarp::Randomize(authFrame.F);
  llarp::Randomize(authFrame.N);
  REQUIRE(authFrame.EncryptAndSign(authMsg, key, remoteIdent));
  llarp::test::run_on(ep->actor(), ctx->HandleHiddenServiceFrame(path, authFrame));
  REQUIRE(authOutcome.has_value());
  CHECK(authOutcome->code == llarp::service::AuthResultCode::eAuthAccepted);
  CHECK(authOutcome->reason == "OKAY");
  llarp::test::wait_idle(ep->actor());

  ep->actor().stop();
}

TEST_CASE_METHOD(
    llarp::test::LlarpTest<>,
    "SendToOrQueue deduplicates concurrent FlushPendingTrafficForService dispatches",
    "[service][outbound]")
{
  llarp::test::TestRouter router;
  router.fakeLoop->onSleep = [&](llarp_time_t delay) {
    router.fakeLoop->nowMs.fetch_add(delay.count());
  };
  auto ep = std::make_shared<TestEndpoint>(&router);
  ep->alignmentTimeout = 100ms;
  ep->LoadKeyFile();
  ep->actor().start("test-ep-flush-dedup");

  llarp::service::Identity remoteIdent;
  remoteIdent.RegenerateKeys();
  const auto remote = remoteIdent.pub.Addr();
  ep->MarkAddressOutbound(remote);

  const std::array<byte_t, 4> payload{byte_t{1}, byte_t{2}, byte_t{3}, byte_t{4}};
  bool flushTrackedDuringBurst = false;
  llarp::test::run_fn(ep->actor(), [&]() {
    for (int i = 0; i < 10; ++i)
      REQUIRE(ep->SendToOrQueue(remote, payload, llarp::service::ProtocolType::TrafficV4));
    flushTrackedDuringBurst = ep->HasPendingOutboundFlush(remote);
  });
  CHECK(flushTrackedDuringBurst);
  llarp::test::wait_idle(ep->actor());
  llarp::test::wait_idle(ep->actor());
  CHECK_FALSE(llarp::test::run_fn(ep->actor(), [&]() { return ep->HasPendingOutboundFlush(remote); }));

  ep->actor().stop();
}

TEST_CASE_METHOD(
    llarp::test::LlarpTest<>,
    "EndpointPathBuilder aliases Endpoint lifetime and enforces intro-path policy",
    "[service][pathbuilder]")
{
  llarp::test::TestRouter router;
  auto ep = std::make_shared<TestEndpoint>(&router);
  ep->LoadKeyFile();

  auto weakPathSet = ep->GetWeak();
  auto weakOwner = ep->GetOwnerWeak();
  auto aliased = ep->Paths().GetSelf();
  CHECK(aliased.get() == &ep->Paths());
  CHECK(ep.use_count() == 2);

  ep.reset();
  CHECK_FALSE(weakPathSet.expired());
  CHECK_FALSE(weakOwner.expired());

  aliased.reset();
  CHECK(weakPathSet.expired());
  CHECK(weakOwner.expired());

  size_t introDiedCount = 0;
  llarp::runtime::Actor actor;
  llarp::service::EndpointPathBuilder builder{
      &router,
      actor,
      llarp::path::min_intro_paths,
      llarp::path::default_len,
      llarp::service::EndpointPathBuilder::Hooks{
          .name = []() { return std::string{"unit-builder"}; },
          .shouldBundleRC = []() { return false; },
          .snodeBlacklist = []() { return std::set<llarp::RouterID>{}; },
          .onIntroPathDied = [&introDiedCount]() { ++introDiedCount; },
          .shouldPublishDescriptors = [](llarp_time_t) { return false; },
          .publishIntroSet = [](const llarp::service::EncryptedIntroSet&, llarp::AbstractRouter*) {
            return false;
          },
          .blacklistSNode = [](const llarp::RouterID&) {},
          .onGotIntro = [](std::shared_ptr<const llarp::dht::GotIntroMessage>) { return false; },
          .onGotRouter = [](std::shared_ptr<const llarp::dht::GotRouterMessage>) { return false; },
          .onGotName = [](std::shared_ptr<const llarp::dht::GotNameMessage>) { return false; },
          .onHSFrame =
              [](llarp::path::Path_ptr,
                 llarp::service::ProtocolFrame&&) -> llarp::runtime::Task<bool> {
            co_return false;
          },
          .onHSFrameFast = [](llarp::path::Path_ptr, llarp::service::ProtocolFrame&&) {
            return false;
          },
          .onSendPacketToRemote = [](std::span<const byte_t>, llarp::service::ProtocolType) {},
          .getSelf = []() -> llarp::path::PathSet_ptr { return nullptr; },
          .getWeak = []() -> std::weak_ptr<llarp::path::PathSet> { return {}; },
      }};

  const auto now = router.Now();
  CHECK(builder.GetRoles() == llarp::path::ePathRoleIntro);
  CHECK(builder.ShouldBuildMore(now));

  auto dummyHop = llarp::test::MakeKeyedRC();
  auto nonIntroPath = std::make_shared<llarp::path::Path>(
      std::vector<llarp::RouterContact>{dummyHop.rc},
      std::weak_ptr<llarp::path::PathSet>{},
      llarp::path::ePathRoleDHT,
      "non-intro",
      actor);
  builder.HandlePathDied(nonIntroPath);
  CHECK(introDiedCount == 0);

  auto introPath = std::make_shared<llarp::path::Path>(
      std::vector<llarp::RouterContact>{dummyHop.rc},
      std::weak_ptr<llarp::path::PathSet>{},
      llarp::path::ePathRoleIntro,
      "intro",
      actor);
  builder.HandlePathDied(introPath);
  CHECK(introDiedCount == 1);
}

TEST_CASE(
    "OutboundIntroSelector penalties, TTL decay, and introset updates",
    "[service][outbound_intro_selector]")
{
  auto makeIntro = [](uint8_t fill, llarp_time_t expiresAt) {
    llarp::service::Introduction intro{};
    intro.router.Fill(fill);
    intro.pathID.Fill(fill);
    intro.expiresAt = expiresAt;
    return intro;
  };

  const llarp_time_t now = 1000s;
  llarp::service::IntroSet initial{};
  initial.timestampSignedAt = now;
  const auto introA = makeIntro(0x11, now + 600s);
  const auto introB = makeIntro(0x22, now + 600s);
  initial.intros = {introA, introB};

  llarp::service::OutboundIntroSelector selector{initial, 0, now};
  REQUIRE(selector.nextIntro == introA);

  // Mark introA bad: first strike expires after BadIntroBaseTTL (30s).
  selector.MarkIntroBad(introA, now);
  CHECK(selector.IsIntroBad(introA, now));
  CHECK(selector.IsIntroBad(introA, now + 29s));
  CHECK_FALSE(selector.IsIntroBad(introA, now + 30s));

  // Avoid introA while healthy alternative introB exists.
  const std::set<llarp::RouterID> emptyBlacklist;
  auto picked = selector.SelectDiverseIntro(introA.router, now, false, introA, emptyBlacklist);
  REQUIRE(picked.has_value());
  CHECK(*picked == introB);

  // Stale and zero-timestamp updates are ignored.
  llarp::service::IntroSet zeroTs = initial;
  zeroTs.timestampSignedAt = 0s;
  CHECK(
      selector.ApplyIntroSetUpdate(zeroTs, now + 5s, introA, emptyBlacklist)
      == llarp::service::OutboundIntroSelector::UpdateOutcome::IgnoredZeroTimestamp);

  llarp::service::IntroSet stale = initial;
  stale.timestampSignedAt = now - 10s;
  CHECK(
      selector.ApplyIntroSetUpdate(stale, now + 5s, introA, emptyBlacklist)
      == llarp::service::OutboundIntroSelector::UpdateOutcome::IgnoredStale);

  // Fresher introset keeps healthy preferred router introB.
  llarp::service::IntroSet fresher = initial;
  fresher.timestampSignedAt = now + 20s;
  CHECK(
      selector.ApplyIntroSetUpdate(fresher, now + 20s, introB, emptyBlacklist)
      == llarp::service::OutboundIntroSelector::UpdateOutcome::Applied);
  CHECK(selector.nextIntro == introB);
}

TEST_CASE(
    "OutboundContext Paths() returns aliasing PathSet pointers backed by OutboundContext",
    "[service][outbound_path_builder]")
{
  llarp::test::TestRouter router;
  auto ep = std::make_shared<TestEndpoint>(&router);
  ep->actor().start("test-ep");
  const auto now = router.Now();
  std::vector<llarp::RouterID> routers;
  const auto introset = MakeIntroSet(2, now, routers);
  auto ctx = std::make_shared<llarp::service::OutboundContext>(introset, *ep);

  auto selfPtr = ctx->Paths().GetSelf();
  auto weakPtr = ctx->Paths().GetWeak();
  CHECK(selfPtr.get() == &ctx->Paths());
  CHECK(weakPtr.lock().get() == &ctx->Paths());
  CHECK(selfPtr.use_count() == 2);
}
