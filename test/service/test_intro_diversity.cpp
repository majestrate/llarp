#include <actor_test_util.hpp>
#include <llarp_test.hpp>
#include <test_router_harness.hpp>

#include <llarp/path/pathbuilder.hpp>
#include <llarp/service/endpoint.hpp>
#include <llarp/service/outbound_context.hpp>
#include <llarp/util/fairness_metrics.hpp>

#include <catch2/catch.hpp>

#include <chrono>
#include <map>
#include <memory>
#include <set>
#include <string>
#include <vector>

using namespace std::chrono_literals;

namespace
{
  struct TestEndpoint final : public llarp::service::Endpoint,
                              public std::enable_shared_from_this<TestEndpoint>
  {
    explicit TestEndpoint(llarp::AbstractRouter* r) : llarp::service::Endpoint{r, nullptr}
    {}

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
  };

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
    auto ctx = std::make_shared<llarp::service::OutboundContext>(introset, ep.get());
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
  auto shiftCtx = std::make_shared<llarp::service::OutboundContext>(introset, ep.get());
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
  auto ctx = std::make_shared<llarp::service::OutboundContext>(introset, ep.get());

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
