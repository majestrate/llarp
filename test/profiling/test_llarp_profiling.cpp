#include <llarp/path/path.hpp>
#include <llarp/profiling.hpp>
#include <llarp/runtime/actor.hpp>
#include <llarp/util/fs.hpp>
#include <llarp/util/time.hpp>
#include <actor_test_util.hpp>

#include <catch2/catch.hpp>

static llarp::RouterID
MakeRouter(const char name)
{
  llarp::RouterID id{};
  id.Fill(name);
  return id;
}

static llarp::path::Path_ptr
MakePath(std::vector<char> hops)
{
  static llarp::runtime::Actor actor;
  std::vector<llarp::RouterContact> pathHops;
  for (const auto& hop : hops)
  {
    llarp::RouterContact rc;
    rc.pubkey.Fill(hop);
    pathHops.push_back(rc);
  }
  return std::make_shared<llarp::path::Path>(
      pathHops, std::weak_ptr<llarp::path::PathSet>{}, 0, "test", actor);
}

TEST_CASE("Unknown routers are not treated as bad", "[profiling]")
{
  llarp::runtime::Actor actor;
  llarp::Profiling profiling{actor};
  profiling.Enable();
  const auto router = MakeRouter('a');

  REQUIRE(not llarp::test::run_on(actor, profiling.IsBadForPath(router)));
  REQUIRE(not llarp::test::run_on(actor, profiling.IsBadForConnect(router)));
  REQUIRE(not llarp::test::run_on(actor, profiling.ShouldPurge(router)));
  REQUIRE(llarp::test::run_on(actor, profiling.NumProfiles()) == 0);
}

TEST_CASE("Repeated hop failures make a router bad for path", "[profiling]")
{
  llarp::runtime::Actor actor;
  llarp::Profiling profiling{actor};
  profiling.Enable();
  const auto router = MakeRouter('b');

  for (int i = 0; i < llarp::Profiling::profiling_chances - 1; ++i)
    llarp::test::run_on(actor, profiling.MarkHopFail(router));

  REQUIRE(not llarp::test::run_on(actor, profiling.IsBadForPath(router)));

  llarp::test::run_on(actor, profiling.MarkHopFail(router));
  REQUIRE(llarp::test::run_on(actor, profiling.IsBadForPath(router)));
  REQUIRE(llarp::test::run_on(actor, profiling.ShouldPurge(router)));
}

TEST_CASE("Repeated connect timeouts make a router bad for connect", "[profiling]")
{
  llarp::runtime::Actor actor;
  llarp::Profiling profiling{actor};
  profiling.Enable();
  const auto router = MakeRouter('c');

  for (int i = 0; i < llarp::Profiling::profiling_chances; ++i)
    llarp::test::run_on(actor, profiling.MarkConnectTimeout(router));

  REQUIRE(llarp::test::run_on(actor, profiling.IsBadForConnect(router)));
  REQUIRE(llarp::test::run_on(actor, profiling.ShouldPurge(router)));
}

TEST_CASE("Path build timeouts mark later hops and become purgeable", "[profiling]")
{
  llarp::runtime::Actor actor;
  llarp::Profiling profiling{actor};
  profiling.Enable();
  auto path = MakePath({'d', 'e', 'f'});

  for (int i = 0; i < llarp::Profiling::profiling_chances + 1; ++i)
    llarp::test::run_on(actor, profiling.MarkPathTimeout(*path));

  REQUIRE(not llarp::test::run_on(actor, profiling.IsBadForPath(MakeRouter('d'))));
  REQUIRE(llarp::test::run_on(actor, profiling.IsBadForPath(MakeRouter('e'))));
  REQUIRE(llarp::test::run_on(actor, profiling.IsBadForPath(MakeRouter('f'))));
  REQUIRE(llarp::test::run_on(actor, profiling.ShouldPurge(MakeRouter('e'))));
}

TEST_CASE("Disabled profiling never marks routers bad", "[profiling]")
{
  llarp::runtime::Actor actor;
  llarp::Profiling profiling{actor};
  const auto router = MakeRouter('g');

  auto path = MakePath({'g', 'j', 'k'});
  for (int i = 0; i < 8; ++i)
  {
    llarp::test::run_on(actor, profiling.MarkHopFail(router));
    llarp::test::run_on(actor, profiling.MarkConnectTimeout(router));
    llarp::test::run_on(actor, profiling.MarkConnectSuccess(router));
    llarp::test::run_on(actor, profiling.MarkPathSuccess(*path));
    llarp::test::run_on(actor, profiling.MarkPathHealthy(*path));
  }

  REQUIRE(not llarp::test::run_on(actor, profiling.IsBadForPath(router)));
  REQUIRE(not llarp::test::run_on(actor, profiling.IsBadForConnect(router)));
  REQUIRE(not llarp::test::run_on(actor, profiling.ShouldPurge(router)));
  REQUIRE(llarp::test::run_on(actor, profiling.NumProfiles()) == 0);
}

TEST_CASE("Tick decays profiles and purges routers whose stats hit zero", "[profiling]")
{
  llarp::runtime::Actor actor;
  llarp::Profiling profiling{actor};
  profiling.Enable();
  const auto router = MakeRouter('h');

  for (int i = 0; i < llarp::Profiling::profiling_chances; ++i)
    llarp::test::run_on(actor, profiling.MarkHopFail(router));

  REQUIRE(llarp::test::run_on(actor, profiling.IsBadForPath(router)));
  REQUIRE(llarp::test::run_on(actor, profiling.NumProfiles()) == 1);

  const auto created = llarp::time_now_ms();
  llarp::test::run_on(actor, profiling.Tick(created + 1s));
  REQUIRE(llarp::test::run_on(actor, profiling.IsBadForPath(router)));

  auto now = created + 31s;
  llarp::test::run_on(actor, profiling.Tick(now));
  REQUIRE(llarp::test::run_on(actor, profiling.NumProfiles()) == 1);
  REQUIRE(not llarp::test::run_on(actor, profiling.IsBadForPath(router)));

  for (int i = 0; i < 8; ++i)
  {
    now += 31s;
    llarp::test::run_on(actor, profiling.Tick(now));
  }

  REQUIRE(llarp::test::run_on(actor, profiling.NumProfiles()) == 0);
  REQUIRE(not llarp::test::run_on(actor, profiling.IsBadForPath(router)));
  REQUIRE(not llarp::test::run_on(actor, profiling.ShouldPurge(router)));
}

TEST_CASE("Healthy path marks keep success ahead of later hop failures", "[profiling]")
{
  llarp::runtime::Actor actor;
  llarp::Profiling profiling{actor};
  profiling.Enable();
  const auto router = MakeRouter('n');
  auto path = MakePath({'m', 'n', 'o'});

  llarp::test::run_on(actor, profiling.MarkPathSuccess(*path));
  for (int i = 0; i < llarp::Profiling::profiling_chances; ++i)
    llarp::test::run_on(actor, profiling.MarkHopFail(router));

  REQUIRE(llarp::test::run_on(actor, profiling.IsBadForPath(router)));

  // success/fail uses integer division, so healthy marks must outpace the fails
  for (int i = 0; i < 9; ++i)
    llarp::test::run_on(actor, profiling.MarkPathHealthy(*path));
  REQUIRE(not llarp::test::run_on(actor, profiling.IsBadForPath(router)));
  REQUIRE(not llarp::test::run_on(actor, profiling.ShouldPurge(router)));
}

TEST_CASE("Healthy path marks clear timeout blame on live hops", "[profiling]")
{
  llarp::runtime::Actor actor;
  llarp::Profiling profiling{actor};
  profiling.Enable();
  auto path = MakePath({'p', 'q', 'r'});

  for (int i = 0; i < llarp::Profiling::profiling_chances + 1; ++i)
    llarp::test::run_on(actor, profiling.MarkPathTimeout(*path));

  REQUIRE(llarp::test::run_on(actor, profiling.IsBadForPath(MakeRouter('q'))));
  llarp::test::run_on(actor, profiling.MarkPathHealthy(*path));
  REQUIRE(llarp::test::run_on(actor, profiling.IsBadForPath(MakeRouter('q'))));
  REQUIRE(llarp::test::run_on(actor, profiling.NumPairs()) > 0);
}

TEST_CASE("Repeated pair failures mark only that directed pair bad", "[profiling]")
{
  llarp::runtime::Actor actor;
  llarp::Profiling profiling{actor};
  profiling.Enable();
  const auto a = MakeRouter('a');
  const auto b = MakeRouter('b');
  const auto c = MakeRouter('c');

  for (int i = 0; i < llarp::Profiling::profiling_chances; ++i)
    llarp::test::run_on(actor, profiling.MarkPairFail(a, b));

  REQUIRE(llarp::test::run_on(actor, profiling.IsBadForPathAfter(a, b)));
  REQUIRE(not llarp::test::run_on(actor, profiling.IsBadForPathAfter(c, b)));
}

TEST_CASE("Four distinct routers failing over a hop marks it globally bad", "[profiling]")
{
  llarp::runtime::Actor actor;
  llarp::Profiling profiling{actor};
  profiling.Enable();
  const auto target = MakeRouter('t');

  for (int i = 0; i < 4; ++i)
    llarp::test::run_on(
        actor, profiling.MarkPairFail(MakeRouter(static_cast<char>('a' + i)), target));

  REQUIRE(llarp::test::run_on(actor, profiling.IsBadForPath(target)));
  REQUIRE(llarp::test::run_on(actor, profiling.ShouldPurge(target)));
}

TEST_CASE(
    "A router that only succeeds with a small peer set is exhausting, not globally bad",
    "[profiling]")
{
  llarp::runtime::Actor actor;
  llarp::Profiling profiling{actor};
  profiling.Enable();
  const auto exhausted = MakeRouter('r');
  const auto goodA = MakeRouter('1');
  const auto goodB = MakeRouter('2');

  llarp::test::run_on(actor, profiling.MarkPairSuccess(exhausted, goodA));
  llarp::test::run_on(actor, profiling.MarkPairSuccess(exhausted, goodB));
  for (int i = 0; i < 4; ++i)
    llarp::test::run_on(
        actor, profiling.MarkPairFail(exhausted, MakeRouter(static_cast<char>('a' + i))));

  REQUIRE(llarp::test::run_on(actor, profiling.IsPeerExhausting(exhausted)));
  REQUIRE(not llarp::test::run_on(actor, profiling.IsBadForPath(exhausted)));
  REQUIRE(not llarp::test::run_on(actor, profiling.IsBadForPathAfter(exhausted, goodA)));
  REQUIRE(llarp::test::run_on(actor, profiling.IsBadForPathAfter(exhausted, MakeRouter('a'))));
}

TEST_CASE("Four pair failures with no successes are not peer exhaustion", "[profiling]")
{
  llarp::runtime::Actor actor;
  llarp::Profiling profiling{actor};
  profiling.Enable();
  const auto router = MakeRouter('r');

  for (int i = 0; i < 4; ++i)
    llarp::test::run_on(
        actor, profiling.MarkPairFail(router, MakeRouter(static_cast<char>('a' + i))));

  REQUIRE(not llarp::test::run_on(actor, profiling.IsPeerExhausting(router)));
}

TEST_CASE("A self-report alone does not make a router exhausting", "[profiling]")
{
  llarp::runtime::Actor actor;
  llarp::Profiling profiling{actor};
  profiling.Enable();
  const auto router = MakeRouter('r');

  std::vector<llarp::HopStatsRecord> records;
  llarp::HopStatsRecord success;
  success.from = router;
  success.to = MakeRouter('1');
  success.successCount = 4;
  records.push_back(success);
  for (int i = 0; i < 4; ++i)
  {
    llarp::HopStatsRecord fail;
    fail.from = router;
    fail.to = MakeRouter(static_cast<char>('a' + i));
    fail.failCount = 4;
    records.push_back(fail);
  }

  REQUIRE(llarp::test::run_on(actor, profiling.ApplyRemoteHopStats(router, records)));
  REQUIRE(not llarp::test::run_on(actor, profiling.IsPeerExhausting(router)));
}

TEST_CASE("A self-report can corroborate exhaustion after local pair data exists", "[profiling]")
{
  llarp::runtime::Actor actor;
  llarp::Profiling profiling{actor};
  profiling.Enable();
  const auto router = MakeRouter('r');

  llarp::test::run_on(actor, profiling.MarkPairFail(router, MakeRouter('a')));

  std::vector<llarp::HopStatsRecord> records;
  llarp::HopStatsRecord success;
  success.from = router;
  success.to = MakeRouter('1');
  success.successCount = 4;
  records.push_back(success);
  for (int i = 0; i < 4; ++i)
  {
    llarp::HopStatsRecord fail;
    fail.from = router;
    fail.to = MakeRouter(static_cast<char>('a' + i));
    fail.failCount = 4;
    records.push_back(fail);
  }

  REQUIRE(llarp::test::run_on(actor, profiling.ApplyRemoteHopStats(router, records)));
  REQUIRE(llarp::test::run_on(actor, profiling.IsPeerExhausting(router)));
}

TEST_CASE("Path success and healthy marks credit pairs without wiping timeouts", "[profiling]")
{
  llarp::runtime::Actor actor;
  llarp::Profiling profiling{actor};
  profiling.Enable();
  auto path = MakePath({'d', 'e', 'f'});

  for (int i = 0; i < llarp::Profiling::profiling_chances + 1; ++i)
    llarp::test::run_on(actor, profiling.MarkPathTimeout(*path));

  REQUIRE(
      llarp::test::run_on(actor, profiling.IsBadForPathAfter(MakeRouter('d'), MakeRouter('e'))));
  llarp::test::run_on(actor, profiling.MarkPathHealthy(*path));
  REQUIRE(llarp::test::run_on(actor, profiling.NumPairs()) > 0);
}

TEST_CASE("Hop stats replies are capped", "[profiling]")
{
  llarp::runtime::Actor actor;
  llarp::Profiling profiling{actor};
  profiling.Enable();

  for (int i = 0; i < 10; ++i)
  {
    llarp::test::run_on(
        actor, profiling.MarkPairSuccess(MakeRouter(static_cast<char>('a' + i)), MakeRouter('z')));
  }

  const auto stats = llarp::test::run_on(actor, profiling.GetHopStats());
  REQUIRE(stats.size() == llarp::Profiling::HopStatsReplyCap);
  REQUIRE(llarp::test::run_on(actor, profiling.ApplyRemoteHopStats(MakeRouter('z'), stats)));
}

TEST_CASE("Remote success does not clear a local bad pair", "[profiling]")
{
  llarp::runtime::Actor actor;
  llarp::Profiling profiling{actor};
  profiling.Enable();
  const auto a = MakeRouter('a');
  const auto b = MakeRouter('b');

  for (int i = 0; i < llarp::Profiling::profiling_chances; ++i)
    llarp::test::run_on(actor, profiling.MarkPairFail(a, b));

  REQUIRE(llarp::test::run_on(actor, profiling.IsBadForPathAfter(a, b)));

  llarp::HopStatsRecord remote;
  remote.from = a;
  remote.to = b;
  remote.successCount = 20;
  REQUIRE(
      llarp::test::run_on(
          actor, profiling.ApplyRemoteHopStats(b, std::vector<llarp::HopStatsRecord>{remote})));
  REQUIRE(llarp::test::run_on(actor, profiling.IsBadForPathAfter(a, b)));
}

TEST_CASE("Pair profiles survive save and load", "[profiling]")
{
  llarp::runtime::Actor actor;
  llarp::Profiling profiling{actor};
  profiling.Enable();
  const auto a = MakeRouter('a');
  const auto b = MakeRouter('b');
  llarp::test::run_on(actor, profiling.MarkPairFail(a, b));
  REQUIRE(llarp::test::run_on(actor, profiling.NumPairs()) == 1);

  const auto path = fs::path{"profiling-pairs-test.dat"};
  REQUIRE(profiling.SaveNow(path));

  llarp::Profiling loaded{actor};
  loaded.Enable();
  REQUIRE(loaded.LoadNow(path));
  REQUIRE(llarp::test::run_on(actor, loaded.NumPairs()) == 1);
  fs::remove(path);
}

TEST_CASE("Thin local history can be corroborated by a remote pair fail", "[profiling]")
{
  llarp::runtime::Actor actor;
  llarp::Profiling profiling{actor};
  profiling.Enable();
  const auto a = MakeRouter('a');
  const auto b = MakeRouter('b');

  llarp::test::run_on(actor, profiling.MarkPairFail(a, b));
  REQUIRE(not llarp::test::run_on(actor, profiling.IsBadForPathAfter(a, b)));
  REQUIRE(llarp::test::run_on(actor, profiling.ShouldQueryHopStats(a, b)));

  llarp::HopStatsRecord remote;
  remote.from = a;
  remote.to = b;
  remote.failCount = llarp::Profiling::profiling_chances;
  REQUIRE(
      llarp::test::run_on(
          actor, profiling.ApplyRemoteHopStats(a, std::vector<llarp::HopStatsRecord>{remote})));
  REQUIRE(llarp::test::run_on(actor, profiling.IsBadForPathAfter(a, b)));
  REQUIRE(not llarp::test::run_on(actor, profiling.ShouldQueryHopStats(a, b)));
}

TEST_CASE("A router self-report does not mark that router globally bad", "[profiling]")
{
  llarp::runtime::Actor actor;
  llarp::Profiling profiling{actor};
  profiling.Enable();
  const auto target = MakeRouter('t');

  std::vector<llarp::HopStatsRecord> records;
  for (int i = 0; i < 4; ++i)
  {
    llarp::HopStatsRecord record;
    record.from = MakeRouter(static_cast<char>('a' + i));
    record.to = target;
    record.failCount = llarp::Profiling::profiling_chances;
    records.push_back(record);
  }

  REQUIRE(llarp::test::run_on(actor, profiling.ApplyRemoteHopStats(target, records)));
  REQUIRE(not llarp::test::run_on(actor, profiling.IsBadForPath(target)));
  REQUIRE(not llarp::test::run_on(actor, profiling.ShouldPurge(target)));
}

TEST_CASE("Other routers reports can corroborate everyone failing over a hop", "[profiling]")
{
  llarp::runtime::Actor actor;
  llarp::Profiling profiling{actor};
  profiling.Enable();
  const auto target = MakeRouter('t');

  for (int i = 0; i < 4; ++i)
  {
    const auto reporter = MakeRouter(static_cast<char>('a' + i));
    llarp::HopStatsRecord record;
    record.from = reporter;
    record.to = target;
    record.failCount = llarp::Profiling::profiling_chances;
    REQUIRE(
        llarp::test::run_on(
            actor,
            profiling.ApplyRemoteHopStats(reporter, std::vector<llarp::HopStatsRecord>{record})));
  }

  REQUIRE(llarp::test::run_on(actor, profiling.IsBadForPath(target)));
}

TEST_CASE("Disabled profiling records no pairs", "[profiling]")
{
  llarp::runtime::Actor actor;
  llarp::Profiling profiling{actor};
  const auto a = MakeRouter('a');
  const auto b = MakeRouter('b');

  llarp::test::run_on(actor, profiling.MarkPairFail(a, b));
  llarp::test::run_on(actor, profiling.MarkPairTimeout(a, b));
  llarp::test::run_on(actor, profiling.MarkPairSuccess(a, b));
  REQUIRE(llarp::test::run_on(actor, profiling.NumPairs()) == 0);
  REQUIRE(not llarp::test::run_on(actor, profiling.IsBadForPathAfter(a, b)));
  REQUIRE(not llarp::test::run_on(actor, profiling.ShouldQueryHopStats(a, b)));
}

TEST_CASE("Tick decays pair profiles until they are forgotten", "[profiling]")
{
  llarp::runtime::Actor actor;
  llarp::Profiling profiling{actor};
  profiling.Enable();
  const auto a = MakeRouter('a');
  const auto b = MakeRouter('b');

  llarp::test::run_on(actor, profiling.MarkPairFail(a, b));
  REQUIRE(llarp::test::run_on(actor, profiling.NumPairs()) == 1);

  auto now = llarp::time_now_ms() + 31s;
  for (int i = 0; i < 8; ++i)
  {
    llarp::test::run_on(actor, profiling.Tick(now));
    now += 31s;
  }

  REQUIRE(llarp::test::run_on(actor, profiling.NumPairs()) == 0);
}

TEST_CASE("ClearProfile drops a dead router immediately", "[profiling]")
{
  llarp::runtime::Actor actor;
  llarp::Profiling profiling{actor};
  profiling.Enable();
  const auto router = MakeRouter('i');

  for (int i = 0; i < llarp::Profiling::profiling_chances; ++i)
    llarp::test::run_on(actor, profiling.MarkHopFail(router));

  REQUIRE(llarp::test::run_on(actor, profiling.ShouldPurge(router)));
  llarp::test::run_on(actor, profiling.ClearProfile(router));
  REQUIRE(llarp::test::run_on(actor, profiling.NumProfiles()) == 0);
  REQUIRE(not llarp::test::run_on(actor, profiling.ShouldPurge(router)));
}

TEST_CASE("ApplyRemoteHopStats rejects self-loops and third-party records", "[profiling][hopstats]")
{
  llarp::runtime::Actor actor;
  llarp::Profiling profiling{actor};
  profiling.Enable();
  const auto attacker = MakeRouter('x');
  const auto target = MakeRouter('t');

  // Self-loop record (from == to) must be rejected.
  llarp::HopStatsRecord selfLoop;
  selfLoop.from = attacker;
  selfLoop.to = attacker;
  selfLoop.failCount = llarp::Profiling::profiling_chances;
  REQUIRE_FALSE(
      llarp::test::run_on(
          actor,
          profiling.ApplyRemoteHopStats(attacker, std::vector<llarp::HopStatsRecord>{selfLoop})));

  // Third-party failure records (neither from nor to equals the reporting peer) must be rejected
  // and must not mark the target globally bad via RemoteFailedOverBy.
  std::vector<llarp::HopStatsRecord> spoofed;
  for (size_t i = 0; i < llarp::Profiling::DistinctFailOverThreshold; ++i)
  {
    llarp::HopStatsRecord record;
    record.from = MakeRouter(static_cast<char>('a' + i));
    record.to = target;
    record.failCount = llarp::Profiling::profiling_chances;
    spoofed.push_back(record);
  }
  REQUIRE_FALSE(llarp::test::run_on(actor, profiling.ApplyRemoteHopStats(attacker, spoofed)));
  REQUIRE_FALSE(llarp::test::run_on(actor, profiling.IsBadForPath(target)));
  REQUIRE_FALSE(llarp::test::run_on(actor, profiling.IsBadForPathAfter(MakeRouter('a'), target)));

  // Mixed batch skips the invalid third-party record while applying the valid record.
  const auto victim = MakeRouter('v');
  llarp::test::run_on(actor, profiling.MarkPairFail(attacker, target));
  llarp::test::run_on(actor, profiling.MarkPairFail(victim, target));
  llarp::HopStatsRecord invalidThirdParty;
  invalidThirdParty.from = victim;
  invalidThirdParty.to = target;
  invalidThirdParty.failCount = llarp::Profiling::profiling_chances;
  llarp::HopStatsRecord validFromAttacker;
  validFromAttacker.from = attacker;
  validFromAttacker.to = target;
  validFromAttacker.failCount = llarp::Profiling::profiling_chances;
  REQUIRE(
      llarp::test::run_on(
          actor,
          profiling.ApplyRemoteHopStats(
              attacker, std::vector<llarp::HopStatsRecord>{invalidThirdParty, validFromAttacker})));
  REQUIRE(llarp::test::run_on(actor, profiling.IsBadForPathAfter(attacker, target)));
  REQUIRE_FALSE(llarp::test::run_on(actor, profiling.IsBadForPathAfter(victim, target)));
}

TEST_CASE("Profiling::Save clears save-in-flight flag on exception", "[profiling]")
{
  llarp::runtime::Actor actor;
  llarp::runtime::Actor stoppedDiskActor;
  llarp::Profiling profiling{actor};
  profiling.Enable();
  llarp::test::run_on(actor, profiling.MarkHopFail(MakeRouter('s')));

  const auto now = llarp::time_now_ms();
  REQUIRE(profiling.BeginSave(now));
  REQUIRE_FALSE(profiling.ShouldSave(now + 2min));

  const auto path = fs::path{"profiling-save-exception-test.dat"};
  REQUIRE_THROWS_AS(
      llarp::test::run_on(actor, profiling.Save(path, stoppedDiskActor)),
      llarp::runtime::ActorNotRunning);
  // Failed save attempts back off to avoid 4Hz retry storms while still retrying after backoff.
  REQUIRE_FALSE(profiling.ShouldSave(now + 250ms));
  REQUIRE_FALSE(profiling.ShouldSave(now + llarp::Profiling::SaveRetryBackoff - 1ms));
  REQUIRE(profiling.ShouldSave(now + llarp::Profiling::SaveRetryBackoff));
  REQUIRE(profiling.ShouldSave(now + 2min));
  REQUIRE(profiling.BeginSave(now + 2min));
  fs::remove(path);
}

TEST_CASE(
    "Profiling::SaveNow and LoadNow round-trip large pair maps (>128B per pair)", "[profiling]")
{
  llarp::runtime::Actor actor;
  llarp::Profiling profiling{actor};
  profiling.Enable();

  constexpr size_t num_pairs = 64;
  for (size_t i = 0; i < num_pairs; ++i)
  {
    llarp::RouterID from;
    llarp::RouterID to;
    from.Fill(static_cast<byte_t>(i + 1));
    to.Fill(static_cast<byte_t>(i + 100));
    llarp::test::run_on(actor, profiling.MarkPairSuccess(from, to));
    llarp::test::run_on(actor, profiling.MarkPairFail(from, to));
    llarp::test::run_on(actor, profiling.MarkPairTimeout(from, to));
  }
  REQUIRE(llarp::test::run_on(actor, profiling.NumPairs()) == num_pairs);

  const auto path = fs::path{"profiling-pairs-roundtrip-test.dat"};
  fs::remove(path);
  REQUIRE(llarp::test::run_fn(actor, [&] { return profiling.SaveNow(path); }));
  REQUIRE(fs::exists(path));
  REQUIRE(fs::file_size(path) > num_pairs * 128);

  llarp::Profiling loaded{actor};
  loaded.Enable();
  REQUIRE(llarp::test::run_fn(actor, [&] { return loaded.LoadNow(path); }));
  REQUIRE(llarp::test::run_on(actor, loaded.NumPairs()) == num_pairs);
  fs::remove(path);
}
