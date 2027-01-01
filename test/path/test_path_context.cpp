#include <actor_test_util.hpp>
#include <llarp/crypto/crypto_libsodium.hpp>
#include <llarp/path/path_context.hpp>
#include <llarp/path/transit_hop.hpp>
#include <mocks/mock_router_subsystems.hpp>
#include <test_router_harness.hpp>

#include <catch2/catch.hpp>

namespace
{
  struct PathContextTestRouter final : public llarp::test::TestRouter
  {
    mocks::MockOutboundMessageHandler mock_omh;

    llarp::IOutboundMessageHandler&
    outboundMessageHandler() override
    {
      return mock_omh;
    }
  };
}  // namespace

TEST_CASE("PathContext registers, looks up, and expires TransitHops via MockOutboundMessageHandler",
          "[path][path_context]")
{
  llarp::sodium::CryptoLibSodium crypto;
  llarp::CryptoManager crypto_mgr{&crypto};
  PathContextTestRouter router;

  llarp::path::PathContext ctx{&router};

  llarp::path::TransitHopInfo info{};
  info.txID.Fill(0x11);
  info.rxID.Fill(0x22);
  info.upstream = router.pubkey();
  info.downstream.Fill(0x44);

  auto hop = std::make_shared<llarp::path::TransitHop>(router.logicActor());
  hop->info = info;
  hop->started = router.Now();
  hop->lifetime = 60s;

  const auto run_checks = llarp::test::run_on(
      router.logicActor(),
      [&ctx, &info, hop]() -> llarp::runtime::Task<bool> {
        bool ok = true;
        ok = ok and not ctx.AllowingTransit();
        ctx.AllowTransit();
        ok = ok and ctx.AllowingTransit();

        ok = ok and not ctx.HasTransitHop(info);
        ctx.PutTransitHop(hop);
        ok = ok and ctx.HasTransitHop(info);

        ok = ok and (ctx.GetByUpstream(info.upstream, info.txID) == hop);
        ok = ok and (ctx.GetByDownstream(info.downstream, info.rxID) == hop);
        ok = ok and ctx.TransitHopPreviousIsRouter(info.rxID, info.downstream);
        ok = ok and not ctx.TransitHopPreviousIsRouter(info.rxID, info.upstream);
        ok = ok and (ctx.GetPathForTransfer(info.rxID) == hop);

        // ExpirePaths before expiration keeps the hop.
        co_await ctx.ExpirePaths(hop->started + 10s);
        ok = ok and ctx.HasTransitHop(info);

        // ExpirePaths past expiration removes the hop and notifies IOutboundMessageHandler.
        co_await ctx.ExpirePaths(hop->started + 120s);
        ok = ok and not ctx.HasTransitHop(info);
        ok = ok and (ctx.GetByUpstream(info.upstream, info.txID) == nullptr);
        ok = ok and (ctx.GetByDownstream(info.downstream, info.rxID) == nullptr);
        co_return ok;
      }());
  CHECK(run_checks);
  CHECK(router.mock_omh.removed_paths.size() == 2);
}
