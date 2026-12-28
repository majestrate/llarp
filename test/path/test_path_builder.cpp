#include <actor_test_util.hpp>
#include <llarp_test.hpp>
#include <test_router_harness.hpp>

#include <llarp/messages/relay_commit.hpp>
#include <llarp/messages/relay_status.hpp>
#include <llarp/path/pathbuilder.hpp>

#include <catch2/catch.hpp>

#include <atomic>
#include <chrono>
#include <memory>
#include <string>
#include <utility>
#include <vector>

namespace
{
  struct TestBuilder final : public llarp::path::Builder,
                             public std::enable_shared_from_this<TestBuilder>
  {
    TestBuilder(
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
      return "test-builder";
    }

    void
    BlacklistSNode(const llarp::RouterID) override
    {}

    void
    SendPacketToRemote(std::span<const byte_t>, llarp::service::ProtocolType) override
    {}

    llarp::runtime::Task<std::optional<llarp::RouterContact>>
    CallSelectFirstHop(std::set<llarp::RouterID> exclude, bool& coolingDown) const
    {
      return SelectFirstHop(std::move(exclude), coolingDown);
    }
  };

  llarp::path::Path_ptr
  MakeReadyPath(
      const std::vector<llarp::RouterContact>& hops,
      const std::shared_ptr<TestBuilder>& builder,
      llarp::path::PathRole roles,
      llarp::runtime::Actor& actor,
      llarp_time_t now,
      llarp_time_t expiryOffset)
  {
    auto path = std::make_shared<llarp::path::Path>(hops, builder, roles, "test-path", actor);
    path->buildStarted = now;
    path->intro.router = llarp::RouterID{hops.back().pubkey};
    path->intro.pathID = path->hops.back().rxID;
    path->intro.latency = 10ms;
    path->intro.expiresAt = now + expiryOffset;
    path->EnterState(llarp::path::ePathEstablished, now);
    builder->AddPath(path);
    return path;
  }
}  // namespace

TEST_CASE_METHOD(
    llarp::test::LlarpTest<>,
    "BuildAndWaitAlignedTo succeeds when path establishes",
    "[path][builder]")
{
  llarp::test::TestRouter router;
  llarp::runtime::Actor builderActor;
  builderActor.start("test-builder");

  const auto firstHop = llarp::test::MakeKeyedRC();
  const auto target = llarp::test::MakeKeyedRC();
  router.AddPeer(firstHop.rc);
  router.AddRC(firstHop.rc);
  router.AddRC(target.rc);

  auto builder = std::make_shared<TestBuilder>(&router, 2, 2, builderActor);

  std::atomic<bool> sawLRCM{false};
  llarp::RouterID sentTo{};
  router.onSend = [&](const llarp::RouterID& remote, const llarp::ILinkMessage& msg) {
    sentTo = remote;
    if (dynamic_cast<const llarp::LR_CommitMessage*>(&msg) != nullptr)
    {
      sawLRCM.store(true);
      builder->ForEachPath([&](const llarp::path::Path_ptr& p) {
        if (p->Endpoint() == target.id() and p->Status() == llarp::path::ePathBuilding)
        {
          p->intro.latency = 15ms;
          p->EnterState(llarp::path::ePathEstablished, router.Now());
        }
      });
    }
    return llarp::SendStatus::Success;
  };

  auto path = llarp::test::run_on(
      builderActor,
      builder->BuildAndWaitAlignedTo(
          target.id(), llarp::path::ePathRoleDHT, llarp::path::short_lifetime));

  REQUIRE(sawLRCM.load());
  REQUIRE(sentTo == firstHop.id());
  REQUIRE(path != nullptr);
  REQUIRE(path->IsReady());
  REQUIRE(path->Endpoint() == target.id());
  REQUIRE(path->SupportsAllRoles(llarp::path::ePathRoleDHT));
  REQUIRE(not path->SupportsAllRoles(llarp::path::ePathRoleIntro));
  REQUIRE(path->hops.size() == 2);
  REQUIRE(path->hops[0].lifetime == llarp::path::short_lifetime);
  REQUIRE(path->hops[1].lifetime == llarp::path::short_lifetime);

  builderActor.stop();
}

TEST_CASE_METHOD(
    llarp::test::LlarpTest<>,
    "BuildAndWaitAlignedTo returns nullptr when LRCM send fails",
    "[path][builder]")
{
  llarp::test::TestRouter router;
  llarp::runtime::Actor builderActor;
  builderActor.start("test-builder");

  const auto firstHop = llarp::test::MakeKeyedRC();
  const auto target = llarp::test::MakeKeyedRC();
  router.AddPeer(firstHop.rc);
  router.AddRC(firstHop.rc);
  router.AddRC(target.rc);

  auto builder = std::make_shared<TestBuilder>(&router, 2, 2, builderActor);

  std::atomic<int> sendCalls{0};
  router.onSend = [&](const llarp::RouterID&, const llarp::ILinkMessage&) {
    ++sendCalls;
    return llarp::SendStatus::NoLink;
  };

  auto path = llarp::test::run_on(
      builderActor,
      builder->BuildAndWaitAlignedTo(
          target.id(), llarp::path::ePathRoleDHT, llarp::path::short_lifetime));

  REQUIRE(sendCalls.load() == 1);
  REQUIRE(path == nullptr);

  builderActor.stop();
}

TEST_CASE_METHOD(
    llarp::test::LlarpTest<>,
    "BuildAndWaitAlignedTo returns nullptr promptly when keygen fails",
    "[path][builder]")
{
  llarp::test::TestRouter router;
  llarp::runtime::Actor builderActor;
  builderActor.start("test-builder");

  const auto firstHop = llarp::test::MakeKeyedRC();
  const auto target = llarp::test::MakeKeyedRC(
      llarp::RouterVersion{{0, 13, 0}, llarp::constants::proto_version}, false);
  router.AddPeer(firstHop.rc);
  router.AddRC(firstHop.rc);
  router.AddRC(target.rc);

  auto builder = std::make_shared<TestBuilder>(&router, 2, 2, builderActor);

  std::atomic<int> sendCalls{0};
  router.onSend = [&](const llarp::RouterID&, const llarp::ILinkMessage&) {
    ++sendCalls;
    return llarp::SendStatus::Success;
  };

  auto path = llarp::test::run_on(
      builderActor,
      builder->BuildAndWaitAlignedTo(
          target.id(), llarp::path::ePathRoleDHT, llarp::path::short_lifetime));

  REQUIRE(sendCalls.load() == 0);
  REQUIRE(path == nullptr);

  builderActor.stop();
}

TEST_CASE_METHOD(
    llarp::test::LlarpTest<>,
    "BuildAndWaitAlignedTo returns nullptr after build timeout",
    "[path][builder]")
{
  llarp::test::TestRouter router;
  llarp::runtime::Actor builderActor;
  builderActor.start("test-builder");

  const auto firstHop = llarp::test::MakeKeyedRC();
  const auto target = llarp::test::MakeKeyedRC();
  router.AddPeer(firstHop.rc);
  router.AddRC(firstHop.rc);
  router.AddRC(target.rc);

  auto builder = std::make_shared<TestBuilder>(&router, 2, 2, builderActor);

  std::atomic<bool> sent{false};
  router.onSend = [&](const llarp::RouterID&, const llarp::ILinkMessage&) {
    sent.store(true);
    return llarp::SendStatus::Success;
  };

  const auto startTime = router.Now();
  router.fakeLoop->onSleep = [&](llarp_time_t delay) {
    if (sent.load())
      router.fakeLoop->nowMs.fetch_add(delay.count());
    else
      std::this_thread::sleep_for(std::chrono::milliseconds{1});
  };

  auto path = llarp::test::run_on(
      builderActor,
      builder->BuildAndWaitAlignedTo(
          target.id(), llarp::path::ePathRoleDHT, llarp::path::short_lifetime));

  REQUIRE(sent.load());
  REQUIRE(path == nullptr);
  REQUIRE(router.Now() >= startTime + llarp::path::build_timeout + 5s);

  builderActor.stop();
}

TEST_CASE_METHOD(
    llarp::test::LlarpTest<>,
    "BuildAndWaitAlignedTo returns nullptr when endpoint RC or first hop is missing",
    "[path][builder]")
{
  llarp::test::TestRouter router;
  llarp::runtime::Actor builderActor;
  builderActor.start("test-builder");

  const auto firstHop = llarp::test::MakeKeyedRC();
  const auto target = llarp::test::MakeKeyedRC();
  auto builder = std::make_shared<TestBuilder>(&router, 2, 2, builderActor);

  // No peers at all
  router.AddRC(target.rc);
  REQUIRE(
      llarp::test::run_on(builderActor, builder->BuildAndWaitAlignedTo(target.id())) == nullptr);

  // First hop exists, but target RC is missing from nodedb
  const auto missing = llarp::test::MakeKeyedRC();
  router.AddPeer(firstHop.rc);
  REQUIRE(
      llarp::test::run_on(builderActor, builder->BuildAndWaitAlignedTo(missing.id())) == nullptr);

  builderActor.stop();
}

TEST_CASE_METHOD(
    llarp::test::LlarpTest<>,
    "StartBuild enforces edge limiter for DHT paths and only sets lastBuild on success",
    "[path][builder]")
{
  llarp::test::TestRouter router;
  llarp::runtime::Actor builderActor;
  builderActor.start("test-builder");

  const auto firstHop = llarp::test::MakeKeyedRC();
  const auto target = llarp::test::MakeKeyedRC();
  const std::vector<llarp::RouterContact> hops{firstHop.rc, target.rc};

  auto builder = std::make_shared<TestBuilder>(&router, 2, 2, builderActor);
  REQUIRE(builder->lastBuild == 0s);

  // Pre-limit the edge router: StartBuild must fail and leave lastBuild untouched
  REQUIRE(router.pathBuildLimiter().Attempt(firstHop.id()));
  auto limited = llarp::test::run_fn(builderActor, [&] {
    return builder->StartBuild(hops, llarp::path::ePathRoleDHT, llarp::path::short_lifetime);
  });
  REQUIRE(limited == nullptr);
  REQUIRE(builder->lastBuild == 0s);

  // Use a fresh edge router: StartBuild succeeds and updates lastBuild to Now()
  const auto freshEdge = llarp::test::MakeKeyedRC();
  const std::vector<llarp::RouterContact> freshHops{freshEdge.rc, target.rc};
  const auto t1 = router.Now();
  auto built = llarp::test::run_fn(builderActor, [&] {
    return builder->StartBuild(freshHops, llarp::path::ePathRoleDHT, llarp::path::short_lifetime);
  });
  REQUIRE(built != nullptr);
  REQUIRE(builder->lastBuild == t1);

  // Immediate second DHT build over the same edge is rate-limited and must not bump lastBuild
  router.fakeLoop->nowMs.fetch_add(500);
  auto second = llarp::test::run_fn(builderActor, [&] {
    return builder->StartBuild(freshHops, llarp::path::ePathRoleDHT, llarp::path::short_lifetime);
  });
  REQUIRE(second == nullptr);
  REQUIRE(builder->lastBuild == t1);

  auto& workerActor = router.workerActor();
  llarp::test::wait_idle(workerActor);
  llarp::test::wait_idle(builderActor);
  builderActor.stop();
}

TEST_CASE_METHOD(
    llarp::test::LlarpTest<>,
    "DHT probe paths do not mutate builder backoff, profiling, or trigger hop-stats queries",
    "[path][builder]")
{
  llarp::test::TestRouter router;
  llarp::runtime::Actor builderActor;
  builderActor.start("test-builder");

  const auto hopA = llarp::test::MakeKeyedRC();
  const auto hopB = llarp::test::MakeKeyedRC();
  const std::vector<llarp::RouterContact> hops{hopA.rc, hopB.rc};

  auto builder = std::make_shared<TestBuilder>(&router, 2, 2, builderActor);

  std::vector<std::pair<llarp::RouterID, std::optional<llarp::RouterID>>> queries;
  router.onQueryHopStats = [&](const llarp::RouterID& target,
                               const std::optional<llarp::RouterID>& peer) {
    queries.emplace_back(target, peer);
  };

  auto dhtPath = std::make_shared<llarp::path::Path>(
      hops, builder, llarp::path::ePathRoleDHT, "dht-probe", builderActor);
  auto introPath = std::make_shared<llarp::path::Path>(
      hops, builder, llarp::path::ePathRoleIntro, "intro-path", builderActor);

  // Elevated build interval before testing HandlePathBuilt
  auto& logicActor = router.logicActor();
  builder->buildIntervalLimit = 2s;
  llarp::test::run_fn(builderActor, [&] { builder->HandlePathBuilt(dhtPath); });
  llarp::test::wait_idle(logicActor);
  REQUIRE(builder->buildIntervalLimit == 2s);
  REQUIRE(llarp::test::run_on(logicActor, router.routerProfiling().GetHopStats()).empty());

  // Non-DHT path resets build interval and records success in profiling
  llarp::test::run_fn(builderActor, [&] { builder->HandlePathBuilt(introPath); });
  llarp::test::wait_idle(logicActor);
  REQUIRE(builder->buildIntervalLimit == llarp::path::PATH_BUILD_RATE);
  const auto statsAfterBuilt =
      llarp::test::run_on(logicActor, router.routerProfiling().GetHopStats());
  REQUIRE(statsAfterBuilt.size() == 1);
  REQUIRE(statsAfterBuilt.front().from == hopA.id());
  REQUIRE(statsAfterBuilt.front().to == hopB.id());
  REQUIRE(statsAfterBuilt.front().successCount == 1);

  // HandlePathBuildFailedAt: DHT path does not back off, intro path does
  const auto beforeFail = builder->buildIntervalLimit;
  llarp::test::run_fn(builderActor, [&] { builder->HandlePathBuildFailedAt(dhtPath, hopB.id()); });
  REQUIRE(builder->buildIntervalLimit == beforeFail);

  llarp::test::run_fn(
      builderActor, [&] { builder->HandlePathBuildFailedAt(introPath, hopB.id()); });
  REQUIRE(builder->buildIntervalLimit == beforeFail + llarp::path::PATH_BUILD_RATE);

  // HandlePathBuildTimeout: DHT path does not back off, mark timeout, or query hop stats
  const auto beforeTimeout = builder->buildIntervalLimit;
  llarp::test::run_fn(builderActor, [&] { builder->HandlePathBuildTimeout(dhtPath); });
  llarp::test::wait_idle(logicActor);
  REQUIRE(builder->buildIntervalLimit == beforeTimeout);
  REQUIRE(queries.empty());
  const auto statsAfterDhtTimeout =
      llarp::test::run_on(logicActor, router.routerProfiling().GetHopStats());
  REQUIRE(statsAfterDhtTimeout.size() == 1);
  REQUIRE(statsAfterDhtTimeout.front().timeoutCount == 0);

  // Intro path timeout backs off, marks timeout, and dispatches hop-stats queries for the pair
  llarp::test::run_fn(builderActor, [&] { builder->HandlePathBuildTimeout(introPath); });
  llarp::test::wait_idle(logicActor);
  REQUIRE(builder->buildIntervalLimit == beforeTimeout + llarp::path::PATH_BUILD_RATE);
  const auto statsAfterIntroTimeout =
      llarp::test::run_on(logicActor, router.routerProfiling().GetHopStats());
  REQUIRE(statsAfterIntroTimeout.size() == 1);
  REQUIRE(statsAfterIntroTimeout.front().timeoutCount == 1);
  REQUIRE(queries.size() == 2);
  REQUIRE(queries[0].first == hopA.id());
  REQUIRE(queries[0].second == hopB.id());
  REQUIRE(queries[1].first == hopB.id());
  REQUIRE(queries[1].second == hopA.id());

  builderActor.stop();
}

TEST_CASE_METHOD(
    llarp::test::LlarpTest<>,
    "PathSet intro selection excludes ePathRoleDHT probe paths",
    "[path][builder]")
{
  llarp::test::TestRouter router;
  llarp::runtime::Actor builderActor;
  builderActor.start("test-builder");

  const auto hopA = llarp::test::MakeKeyedRC();
  const auto hopB = llarp::test::MakeKeyedRC();
  const auto hopC = llarp::test::MakeKeyedRC();
  auto builder = std::make_shared<TestBuilder>(&router, 2, 2, builderActor);

  const auto now = router.Now();
  auto introPath = MakeReadyPath(
      {hopA.rc, hopB.rc}, builder, llarp::path::ePathRoleIntro, builderActor, now, 60s);
  auto dhtPath = MakeReadyPath(
      {hopA.rc, hopC.rc}, builder, llarp::path::ePathRoleDHT, builderActor, now, 120s);

  const auto intros =
      builder->GetCurrentIntroductionsWithFilter([](const llarp::service::Introduction&) {
        return true;
      });
  REQUIRE(intros.has_value());
  REQUIRE(intros->size() == 1);
  REQUIRE(intros->begin()->router == hopB.id());
  REQUIRE(intros->begin()->pathID == introPath->intro.pathID);

  llarp::service::Introduction newest{};
  REQUIRE(builder->GetNewestIntro(newest));
  REQUIRE(newest.router == hopB.id());
  REQUIRE(newest.pathID == introPath->intro.pathID);

  // Role-filtered lookup separates DHT and intro paths
  REQUIRE(builder->GetPathByRouter(hopC.id(), llarp::path::ePathRoleDHT) == dhtPath);
  REQUIRE(builder->GetPathByRouter(hopC.id(), llarp::path::ePathRoleIntro) == nullptr);
  REQUIRE(builder->GetPathByRouter(hopB.id(), llarp::path::ePathRoleIntro) == introPath);

  // Keyed lookup spreads multiple conversations deterministically across all ready paths to a
  // shared endpoint router rather than pinning every flow to one cached path.
  auto introPath2 = MakeReadyPath(
      {hopC.rc, hopB.rc}, builder, llarp::path::ePathRoleIntro, builderActor, now, 90s);
  auto first = builder->GetPathByRouterForKey(hopB.id(), 0, llarp::path::ePathRoleIntro);
  auto second = builder->GetPathByRouterForKey(hopB.id(), 1, llarp::path::ePathRoleIntro);
  REQUIRE(first != nullptr);
  REQUIRE(second != nullptr);
  REQUIRE(first != second);
  REQUIRE((first == introPath or first == introPath2));
  REQUIRE((second == introPath or second == introPath2));
  REQUIRE(builder->GetPathByRouterForKey(hopB.id(), 0, llarp::path::ePathRoleIntro) == first);
  REQUIRE(builder->GetPathByRouterForKey(hopB.id(), 1, llarp::path::ePathRoleIntro) == second);

  builderActor.stop();
}

TEST_CASE_METHOD(
    llarp::test::LlarpTest<>,
    "SelectFirstHop and GetHopsForBuild reschedule onto BuilderActor",
    "[path][builder]")
{
  llarp::test::TestRouter router;
  llarp::runtime::Actor builderActor;
  llarp::runtime::Actor callerActor;
  builderActor.start("test-builder-h9");
  callerActor.start("test-caller-h9");

  auto builder = std::make_shared<TestBuilder>(&router, 2, 2, builderActor);

  // Empty nodedb and peers: both SelectFirstHop and GetHopsForBuild return nullopt on BuilderActor
  bool onBuilderAfterSelect = false;
  bool onBuilderAfterEmptyGet = false;
  bool firstHadValue = true;
  bool emptyHopsHadValue = true;
  llarp::test::run_on(callerActor, [&]() -> llarp::runtime::Task<void> {
    bool coolingDown = false;
    const auto first = co_await builder->CallSelectFirstHop({}, coolingDown);
    onBuilderAfterSelect = builderActor.on_actor();
    firstHadValue = first.has_value();

    const auto hops = co_await builder->GetHopsForBuild();
    onBuilderAfterEmptyGet = builderActor.on_actor();
    emptyHopsHadValue = hops.has_value();
  }());
  REQUIRE(onBuilderAfterSelect);
  REQUIRE_FALSE(firstHadValue);
  REQUIRE(onBuilderAfterEmptyGet);
  REQUIRE_FALSE(emptyHopsHadValue);

  // Populated nodedb and peer: GetHopsForBuild succeeds and resumes on BuilderActor
  const auto firstHop = llarp::test::MakeKeyedRC();
  const auto target = llarp::test::MakeKeyedRC();
  router.AddPeer(firstHop.rc);
  router.AddPeer(target.rc);
  router.AddRC(firstHop.rc);
  router.AddRC(target.rc);

  bool onBuilderAfterFoundGet = false;
  std::optional<std::vector<llarp::RouterContact>> foundHops;
  llarp::test::run_on(callerActor, [&]() -> llarp::runtime::Task<void> {
    foundHops = co_await builder->GetHopsForBuild();
    onBuilderAfterFoundGet = builderActor.on_actor();
  }());
  REQUIRE(onBuilderAfterFoundGet);
  REQUIRE(foundHops.has_value());
  REQUIRE(foundHops->size() == 2);

  callerActor.stop();
  builderActor.stop();
}

TEST_CASE_METHOD(
    llarp::test::LlarpTest<>,
    "HandleLRSM first-hop failure marks only hop 0 and queries hop 0 alone",
    "[path][builder]")
{
  llarp::test::TestRouter router;
  llarp::runtime::Actor builderActor;
  builderActor.start("test-builder-m9");

  const auto hop0 = llarp::test::MakeKeyedRC();
  const auto hop1 = llarp::test::MakeKeyedRC();
  const std::vector<llarp::RouterContact> hops{hop0.rc, hop1.rc};
  auto builder = std::make_shared<TestBuilder>(&router, 2, 2, builderActor);

  std::vector<std::pair<llarp::RouterID, std::optional<llarp::RouterID>>> queries;
  router.onQueryHopStats = [&](const llarp::RouterID& target,
                               const std::optional<llarp::RouterID>& peer) {
    queries.emplace_back(target, peer);
  };

  auto path = std::make_shared<llarp::path::Path>(
      hops, builder, llarp::path::ePathRoleIntro, "first-hop-fail", builderActor);
  path->hops[0].shared.Fill(0x41);
  path->hops[1].shared.Fill(0x42);

  llarp::LR_StatusMessage statusMsg{};
  REQUIRE(statusMsg.AddFrame(path->hops[1].shared, llarp::LR_StatusRecord::SUCCESS));
  REQUIRE(statusMsg.AddFrame(path->hops[0].shared, llarp::LR_StatusRecord::FAIL_CONGESTION));

  auto& logicActor = router.logicActor();
  REQUIRE(llarp::test::run_on(builderActor, path->HandleLRSM(0, statusMsg.frames, &router)));
  llarp::test::wait_idle(logicActor);

  REQUIRE(llarp::test::run_on(logicActor, router.routerProfiling().NumPairs()) == 0);
  REQUIRE(llarp::test::run_on(logicActor, router.routerProfiling().GetHopStats()).empty());
  REQUIRE(llarp::test::run_on(logicActor, router.routerProfiling().NumProfiles()) == 1);
  REQUIRE(queries.size() == 1);
  REQUIRE(queries[0].first == hop0.id());
  REQUIRE_FALSE(queries[0].second.has_value());

  builderActor.stop();
}
