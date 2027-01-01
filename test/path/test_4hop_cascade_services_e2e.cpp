#include <path/cascade_e2e_harness.hpp>

#include <llarp/crypto/crypto_libsodium.hpp>
#include <llarp/dht/context.hpp>
#include <llarp/dht/messages/findintro.hpp>
#include <llarp/dht/messages/findrouter.hpp>
#include <llarp/dht/messages/pubintro.hpp>
#include <llarp/exit/exit_messages.hpp>
#include <llarp/nodedb.hpp>
#include <llarp/routing/dht_message.hpp>
#include <llarp/routing/path_latency_message.hpp>
#include <llarp/service/identity.hpp>
#include <llarp/service/intro_set.hpp>

#include <catch2/catch.hpp>

#include <memory>

using llarp::test::cascade::CascadeBuilder;
using llarp::test::cascade::FourHopCascade;

TEST_CASE(
    "End-to-end 4-hop cascade routes DHT FindRouter, PublishIntro, and FindIntro over the path",
    "[path][e2e][cascade][dht]")
{
  llarp::sodium::CryptoLibSodium crypto;
  llarp::CryptoManager crypto_mgr{&crypto};

  FourHopCascade net{1400};
  // Populate every relay's nodedb with all 4 relays so FindRouter(R2) resolves at R4 and
  // PublishIntro/FindIntro have IntroSetStorageRedundancy (4) known routers on every relay.
  for (auto& dst : net.relays)
  {
    for (auto& src : net.relays)
      dst->AddRC(src->rc());
  }

  auto builder =
      std::make_shared<CascadeBuilder>(net.client.get(), 4, 4, net.client->logicActor());
  auto path = net.BuildAndEstablish(builder, *net.client);
  REQUIRE(path != nullptr);

  // 1. Send FindRouterMessage(R2) over the 4-hop cascade and verify GotRouterMessage returns.
  {
    const size_t before = net.mesh.TranscriptSnapshot().size();
    llarp::routing::DHTMessage dht_req;
    dht_req.M.emplace_back(
        std::in_place_type<llarp::dht::FindRouterMessage>, uint64_t{3001}, net.relays[1]->id());

    REQUIRE(llarp::test::run_on(
        net.client->logicActor(),
        path->SendRoutingMessage(llarp::routing::MessageView{dht_req}, net.client.get())));

    // Expect 4 RelayUpstream + 4 RelayDownstream carrying GotRouterMessage back to client.
    CHECK(net.mesh.PumpUntil(
        [&net, before]() { return net.mesh.TranscriptSnapshot().size() >= before + 8; }));

    const auto xfers = net.mesh.TranscriptSnapshot();
    REQUIRE(xfers.size() >= before + 8);
    CHECK(xfers[before + 0].from_name == "client");
    CHECK(xfers[before + 0].msg_name == "RelayUpstream");
    CHECK(xfers[before + 3].to_name == "R4");
    CHECK(xfers[before + 4].from_name == "R4");
    CHECK(xfers[before + 4].msg_name == "RelayDownstream");
    CHECK(xfers[before + 7].to_name == "client");
    CHECK(xfers[before + 7].msg_name == "RelayDownstream");
  }

  // 2. Publish a signed EncryptedIntroSet over the 4-hop cascade and retrieve it via FindIntro.
  {
    llarp::service::Identity svc_ident;
    svc_ident.RegenerateKeys();

    llarp::service::IntroSet introset;
    introset.addressKeys = svc_ident.pub;
    introset.timestampSignedAt = net.loop->time_now();
    llarp::service::Introduction intro;
    intro.router = net.relays[3]->id();
    intro.pathID = path->hops[3].rxID;
    intro.expiresAt = net.loop->time_now() + 10min;
    introset.intros.push_back(intro);

    auto maybe_enc = svc_ident.EncryptAndSignIntroSet(introset, net.loop->time_now());
    REQUIRE(maybe_enc.has_value());
    if (not maybe_enc.has_value())
      return;
    const auto& enc_introset = *maybe_enc;

    // Pick a deterministic relayOrder whose target relay is distinct from R4 so R4 exercises full
    // relayed DHT propagation (PublishIntro -> target_relay) and lookup (FindIntro -> target_relay
    // -> GotIntro -> 4-hop RelayDownstream -> client).
    const llarp::dht::Key_t location{enc_introset.derivedSigningKey.data()};
    const auto closest = llarp::test::run_on(
        net.relays[3]->nodeDBActor,
        net.relays[3]->nodedb()->FindManyClosestTo(location, llarp::dht::IntroSetStorageRedundancy));
    REQUIRE(closest.size() == llarp::dht::IntroSetStorageRedundancy);
    uint64_t target_order = 0;
    llarp::test::cascade::CascadeNode* target_relay = nullptr;
    for (size_t idx = 0; idx < closest.size(); ++idx)
    {
      if (closest[idx].pubkey != net.relays[3]->id())
      {
        target_order = idx;
        for (auto& r : net.relays)
        {
          if (r->id() == closest[idx].pubkey)
            target_relay = r.get();
        }
        break;
      }
    }
    REQUIRE(target_relay != nullptr);

    // PublishIntro over the 4-hop cascade -> R4 propagates to target_relay -> GotIntro returns to
    // client.
    llarp::routing::DHTMessage pub_req;
    pub_req.M.emplace_back(
        std::in_place_type<llarp::dht::PublishIntroMessage>,
        enc_introset,
        uint64_t{3002},
        /*relayed=*/true,
        target_order);
    REQUIRE(llarp::test::run_on(
        net.client->logicActor(),
        path->SendRoutingMessage(llarp::routing::MessageView{pub_req}, net.client.get())));
    CHECK(net.mesh.PumpUntil([&builder]() {
      std::scoped_lock lock{builder->events_mtx};
      return not builder->got_intros.empty();
    }));

    // Verify target_relay's DHT now holds the published EncryptedIntroSet.
    const auto stored = target_relay->dht()->impl->GetIntroSetByLocation(location);
    REQUIRE(stored.has_value());
    if (stored.has_value())
      CHECK(stored->derivedSigningKey == enc_introset.derivedSigningKey);

    // Query it back over the 4-hop cascade with FindIntroMessage targeting target_relay.
    const size_t prev_got_intros = [&builder]() {
      std::scoped_lock lock{builder->events_mtx};
      return builder->got_intros.size();
    }();
    llarp::routing::DHTMessage find_req;
    find_req.M.emplace_back(
        std::in_place_type<llarp::dht::FindIntroMessage>, uint64_t{3003}, location, target_order);
    REQUIRE(llarp::test::run_on(
        net.client->logicActor(),
        path->SendRoutingMessage(llarp::routing::MessageView{find_req}, net.client.get())));
    REQUIRE(net.mesh.PumpUntil([&builder, prev_got_intros]() {
      std::scoped_lock lock{builder->events_mtx};
      return builder->got_intros.size() > prev_got_intros;
    }));
    {
      std::scoped_lock lock{builder->events_mtx};
      const auto& got = builder->got_intros.back();
      REQUIRE(got != nullptr);
      REQUIRE_FALSE(got->found.empty());
      CHECK(got->found[0].derivedSigningKey == enc_introset.derivedSigningKey);
    }
  }
}

TEST_CASE(
    "End-to-end 4-hop cascade exit control lifecycle: reject, grant, update path, and close",
    "[path][e2e][cascade][exit]")
{
  llarp::sodium::CryptoLibSodium crypto;
  llarp::CryptoManager crypto_mgr{&crypto};

  SECTION("ObtainExit is rejected when R4 does not permit exits")
  {
    FourHopCascade net{1420};
    net.relays[3]->mock_exit.allow_obtain = false;

    auto builder =
        std::make_shared<CascadeBuilder>(net.client.get(), 4, 4, net.client->logicActor());
    auto path = net.BuildAndEstablish(builder, *net.client);
    REQUIRE(path != nullptr);

    llarp::routing::ObtainExitMessage oxm;
    oxm.T = 6001;
    oxm.E = 1;
    oxm.X = net.loop->time_now().count() + 60000;
    REQUIRE(oxm.Sign(net.client->identity()));

    std::optional<llarp_time_t> result;
    bool done = false;
    net.client->logicActor().dispatch(
        [&path, oxm, router = net.client.get(), &result, &done]() -> llarp::runtime::Task<void> {
          result = co_await path->ObtainExit(oxm, router);
          done = true;
        });
    REQUIRE(net.mesh.PumpUntil([&done]() { return done; }));
    REQUIRE(result.has_value());
    // RejectExitMessage leaves ePathRoleExit unset and creates no exit endpoint on R4.
    CHECK_FALSE(path->SupportsAllRoles(llarp::path::ePathRoleExit));
    CHECK(net.relays[3]->mock_exit.created.empty());
  }

  SECTION("ObtainExit grant, UpdateExit migration to second 4-hop path, and CloseExit")
  {
    FourHopCascade net{1430};
    net.relays[3]->mock_exit.allow_obtain = true;

    auto builder =
        std::make_shared<CascadeBuilder>(net.client.get(), 4, 4, net.client->logicActor());
    auto path1 = net.BuildAndEstablish(builder, *net.client);
    auto path2 = net.BuildAndEstablish(builder, *net.client);
    REQUIRE(path1 != nullptr);
    REQUIRE(path2 != nullptr);

    // 1. Obtain exit on path1 -> GrantExitMessage sets ePathRoleExit.
    llarp::routing::ObtainExitMessage oxm;
    oxm.T = 6002;
    oxm.E = 1;
    oxm.X = net.loop->time_now().count() + 60000;
    REQUIRE(oxm.Sign(net.client->identity()));

    std::optional<llarp_time_t> obtain_res;
    bool obtain_done = false;
    net.client->logicActor().dispatch(
        [&path1, oxm, router = net.client.get(), &obtain_res, &obtain_done]()
            -> llarp::runtime::Task<void> {
          obtain_res = co_await path1->ObtainExit(oxm, router);
          obtain_done = true;
        });
    REQUIRE(net.mesh.PumpUntil([&obtain_done]() { return obtain_done; }));
    REQUIRE(obtain_res.has_value());
    if (obtain_res.has_value())
      CHECK(*obtain_res == 0s);
    CHECK(path1->SupportsAllRoles(llarp::path::ePathRoleExit));
    REQUIRE(net.relays[3]->mock_exit.created.size() == 1);

    // 2. Migrate exit session from path1 to path2 via UpdateExitMessage.
    llarp::routing::UpdateExitMessage uxm;
    uxm.P = path1->hops[3].rxID;
    uxm.T = 6003;
    llarp::Randomize(uxm.Y);
    REQUIRE(uxm.Sign(net.client->identity()));

    const size_t before_update = net.mesh.TranscriptSnapshot().size();
    REQUIRE(llarp::test::run_on(
        net.client->logicActor(),
        path2->SendRoutingMessage(llarp::routing::MessageView{uxm}, net.client.get())));

    // Expect UpdateExitVerifyMessage to travel R4 -> R3 -> R2 -> R1 -> client.
    REQUIRE(net.mesh.PumpUntil(
        [&net, before_update]() { return net.mesh.TranscriptSnapshot().size() >= before_update + 8; }));
    REQUIRE(net.relays[3]->mock_exit.created[0]->updated_paths.size() == 1);
    CHECK(net.relays[3]->mock_exit.created[0]->updated_paths[0] == path2->hops[3].rxID);

    // 3. Close exit on path2 -> signed CloseExitMessage reply + MockExitEndpoint::Close().
    llarp::routing::CloseExitMessage cxm;
    llarp::Randomize(cxm.Y);
    REQUIRE(cxm.Sign(net.client->identity()));

    REQUIRE(llarp::test::run_on(
        net.client->logicActor(), path2->SendExitClose(cxm, net.client.get())));

    REQUIRE(net.mesh.PumpUntil([&net]() { return net.relays[3]->mock_exit.created[0]->closed; }));
    net.mesh.PumpUntilIdle();
    CHECK(net.relays[3]->mock_exit.created[0]->closed);
    CHECK_FALSE(path2->SupportsAllRoles(llarp::path::ePathRoleExit));
  }
}

TEST_CASE(
    "End-to-end 4-hop cascade periodic latency probe keeps path healthy and mid-life blackhole "
    "triggers timeout",
    "[path][e2e][cascade][health]")
{
  llarp::sodium::CryptoLibSodium crypto;
  llarp::CryptoManager crypto_mgr{&crypto};

  FourHopCascade net{1450};
  auto builder =
      std::make_shared<CascadeBuilder>(net.client.get(), 4, 4, net.client->logicActor());
  auto path = net.BuildAndEstablish(builder, *net.client);
  REQUIRE(path != nullptr);
  CHECK(path->IsReady());

  // 1. Advance past latency_interval and tick: Path::Tick must emit a 4-hop PathLatencyMessage
  // probe and keep the path established after the pong returns.
  net.loop->nowMs.fetch_add(std::chrono::milliseconds{llarp::path::latency_interval + 1s}.count());
  const size_t before_probe = net.mesh.TranscriptSnapshot().size();
  llarp::test::run_on(
      net.client->logicActor(), path->Tick(net.loop->time_now(), net.client.get()));

  REQUIRE(net.mesh.PumpUntil(
      [&net, before_probe]() { return net.mesh.TranscriptSnapshot().size() >= before_probe + 8; }));
  net.mesh.PumpUntilIdle();
  CHECK(path->IsReady());
  CHECK(path->Status() == llarp::path::ePathEstablished);

  // 2. Mid-life blackhole: drop all RelayUpstream frames between R2 and R3, advance past
  // alive_timeout, and tick -> path transitions to ePathTimeout and invokes HandlePathDied.
  net.mesh.on_deliver = [](llarp::test::cascade::WireTransfer& xfer) {
    return not(xfer.from_name == "R2" and xfer.to_name == "R3" and xfer.msg_name == "RelayUpstream");
  };

  net.loop->nowMs.fetch_add(std::chrono::milliseconds{llarp::path::alive_timeout + 2s}.count());
  // First tick triggers a latency probe (which gets blackholed at R2->R3); drain it, then tick
  // again past alive_timeout so Path::Tick marks the path dead.
  llarp::test::run_on(
      net.client->logicActor(), path->Tick(net.loop->time_now(), net.client.get()));
  net.mesh.PumpUntilIdle();

  llarp::test::run_on(
      net.client->logicActor(), path->Tick(net.loop->time_now(), net.client.get()));

  CHECK(path->Status() == llarp::path::ePathTimeout);
  CHECK_FALSE(path->IsReady());
  {
    std::scoped_lock lock{builder->events_mtx};
    REQUIRE(builder->died_paths.size() == 1);
    CHECK(builder->died_paths[0] == path);
  }
}
