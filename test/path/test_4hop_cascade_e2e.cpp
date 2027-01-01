#include <path/cascade_e2e_harness.hpp>

#include <llarp/crypto/crypto_libsodium.hpp>
#include <llarp/messages/relay_commit.hpp>
#include <llarp/messages/relay_status.hpp>
#include <llarp/routing/path_latency_message.hpp>
#include <llarp/serialize.hpp>

#include <catch2/catch.hpp>

#include <array>
#include <tuple>
#include <vector>

using llarp::test::cascade::CascadeBuilder;
using llarp::test::cascade::FourHopCascade;

TEST_CASE(
    "End-to-end 4-hop cascade path build exercises link, serialization, onion, path, and routing "
    "layers",
    "[path][e2e][cascade]")
{
  llarp::sodium::CryptoLibSodium crypto;
  llarp::CryptoManager crypto_mgr{&crypto};

  FourHopCascade net{1090};
  auto builder =
      std::make_shared<CascadeBuilder>(net.client.get(), 4, 4, net.client->logicActor());

  auto path = net.BuildAndEstablish(builder, *net.client);
  REQUIRE(path != nullptr);

  // 1. Verify exact 8-step wire cascade: 4 RelayCommits forward, 4 RelayStatuses back.
  {
    const auto xfers = net.mesh.TranscriptSnapshot();
    REQUIRE(xfers.size() >= 8);
    const std::array<std::tuple<std::string, std::string, std::string>, 8> expected_hops{{
        {"client", "R1", "RelayCommit"},
        {"R1", "R2", "RelayCommit"},
        {"R2", "R3", "RelayCommit"},
        {"R3", "R4", "RelayCommit"},
        {"R4", "R3", "RelayStatus"},
        {"R3", "R2", "RelayStatus"},
        {"R2", "R1", "RelayStatus"},
        {"R1", "client", "RelayStatus"},
    }};
    for (size_t i = 0; i < expected_hops.size(); ++i)
    {
      CHECK(xfers[i].from_name == std::get<0>(expected_hops[i]));
      CHECK(xfers[i].to_name == std::get<1>(expected_hops[i]));
      CHECK(xfers[i].msg_name == std::get<2>(expected_hops[i]));
      CHECK_FALSE(xfers[i].wire_bytes.empty());
    }
  }

  // 2. Verify Client Path state, latency, callback, and hop alignment.
  CHECK(path->IsReady());
  CHECK(path->intro.latency > 0s);
  REQUIRE(path->hops.size() == 4);
  for (size_t i = 0; i < 4; ++i)
    CHECK(path->hops[i].rc.pubkey == net.relays[i]->id());
  {
    std::scoped_lock lock{builder->events_mtx};
    CHECK(builder->built_paths.size() == 1);
  }

  // 3. Verify every relay's PathContext holds its TransitHop with matching PathIDs.
  for (size_t i = 0; i < 4; ++i)
  {
    const auto& hop_cfg = path->hops[i];
    const auto upstream_id = (i + 1 < 4) ? net.relays[i + 1]->id() : net.relays[i]->id();
    const auto downstream_id = (i == 0) ? net.client->id() : net.relays[i - 1]->id();

    const bool has_hop = llarp::test::run_fn(
        net.relays[i]->logicActor(),
        [&relay = net.relays[i], upstream_id, downstream_id, &hop_cfg]() {
          auto by_up = relay->pathContext().GetByUpstream(upstream_id, hop_cfg.txID);
          auto by_down = relay->pathContext().GetByDownstream(downstream_id, hop_cfg.rxID);
          return by_up != nullptr and by_up == by_down;
        });
    CHECK(has_hop);
  }

  // Endpoint relay (R4) must also serve GetPathForTransfer for the path's endpoint rxID.
  const bool endpoint_transfer_ready = llarp::test::run_fn(
      net.relays[3]->logicActor(), [&r4 = net.relays[3], &end_rx = path->hops[3].rxID]() {
        return r4->pathContext().GetPathForTransfer(end_rx) != nullptr;
      });
  CHECK(endpoint_transfer_ready);

  // 4. Send a PathLatencyMessage over the established 4-hop cascade and verify 4x RelayUpstream +
  // 4x RelayDownstream round-trip back to Client.
  const size_t before_latency = net.mesh.TranscriptSnapshot().size();

  llarp::routing::PathLatencyMessage ping;
  ping.T = 4242;
  const bool sent_ping = llarp::test::run_on(
      net.client->logicActor(),
      path->SendRoutingMessage(llarp::routing::MessageView{ping}, net.client.get()));
  REQUIRE(sent_ping);

  const bool got_pong = net.mesh.PumpUntil(
      [&net, before_latency]() { return net.mesh.TranscriptSnapshot().size() >= before_latency + 8; });
  CHECK(got_pong);

  {
    const auto xfers = net.mesh.TranscriptSnapshot();
    REQUIRE(xfers.size() >= before_latency + 8);
    CHECK(xfers[before_latency + 0].from_name == "client");
    CHECK(xfers[before_latency + 0].to_name == "R1");
    CHECK(xfers[before_latency + 0].msg_name == "RelayUpstream");
    CHECK(xfers[before_latency + 3].from_name == "R3");
    CHECK(xfers[before_latency + 3].to_name == "R4");
    CHECK(xfers[before_latency + 3].msg_name == "RelayUpstream");
    CHECK(xfers[before_latency + 4].from_name == "R4");
    CHECK(xfers[before_latency + 4].to_name == "R3");
    CHECK(xfers[before_latency + 4].msg_name == "RelayDownstream");
    CHECK(xfers[before_latency + 7].from_name == "R1");
    CHECK(xfers[before_latency + 7].to_name == "client");
    CHECK(xfers[before_latency + 7].msg_name == "RelayDownstream");
  }
}

TEST_CASE(
    "End-to-end 4-hop cascade failure at every hop blames the right relay and cleans up transit "
    "hops",
    "[path][e2e][cascade]")
{
  llarp::sodium::CryptoLibSodium crypto;
  llarp::CryptoManager crypto_mgr{&crypto};

  const std::array<std::tuple<size_t, llarp::SendStatus, const char*>, 3> cases{{
      {0, llarp::SendStatus::NoLink, "R1->R2 NoLink"},
      {1, llarp::SendStatus::Congestion, "R2->R3 Congestion"},
      {2, llarp::SendStatus::Timeout, "R3->R4 Timeout"},
  }};

  for (const auto& [fail_sender_idx, fail_status, label] : cases)
  {
    DYNAMIC_SECTION(label)
    {
      FourHopCascade net{static_cast<uint16_t>(1120 + fail_sender_idx * 10)};
      const auto target_id = net.relays[fail_sender_idx + 1]->id();
      net.relays[fail_sender_idx]->onSend = [&sender = net.relays[fail_sender_idx],
                                             target_id,
                                             fail_status,
                                             &mesh = net.mesh](
                                                const llarp::RouterID& remote,
                                                const llarp::LinkMessageView& msg) {
        if (remote == target_id)
          return fail_status;
        mesh.Enqueue(sender->name, sender->id(), remote, msg);
        return llarp::SendStatus::Success;
      };

      auto builder =
          std::make_shared<CascadeBuilder>(net.client.get(), 4, 4, net.client->logicActor());
      auto hop_rcs = net.HopRCs();
      auto path = llarp::test::run_fn(net.client->logicActor(), [&builder, &hop_rcs]() {
        return builder->StartBuild(hop_rcs, llarp::path::ePathRoleAny, llarp::path::default_lifetime);
      });
      REQUIRE(path != nullptr);

      const bool got_fail = net.mesh.PumpUntil([&builder]() {
        std::scoped_lock lock{builder->events_mtx};
        return not builder->failed_hops.empty();
      });
      REQUIRE(got_fail);
      net.mesh.PumpUntilIdle();

      // Failing target and any hops after it must never have received a RelayCommit.
      const auto xfers = net.mesh.TranscriptSnapshot();
      for (size_t skip = fail_sender_idx + 1; skip < 4; ++skip)
      {
        const std::string forbidden = "R" + std::to_string(skip + 1);
        for (const auto& xfer : xfers)
          CHECK(xfer.to_name != forbidden);
      }

      // Client must blame the unreachable target relay and have no established path.
      {
        std::scoped_lock lock{builder->events_mtx};
        REQUIRE(builder->failed_hops.size() == 1);
        CHECK(builder->failed_hops[0].second == target_id);
      }
      const auto ready = llarp::test::run_fn(net.client->logicActor(), [&builder]() {
        return builder->PickEstablishedPath(llarp::path::ePathRoleAny);
      });
      CHECK(ready == nullptr);

      // Upstream relays marked their TransitHop for destruction; ExpirePaths must reap them all.
      const auto now = net.loop->time_now();
      for (size_t i = 0; i <= fail_sender_idx; ++i)
      {
        llarp::test::run_on(net.relays[i]->logicActor(), net.relays[i]->pathContext().ExpirePaths(now));
        const bool still_present = llarp::test::run_fn(
            net.relays[i]->logicActor(), [&relay = net.relays[i], &hop_cfg = path->hops[i], i, &net]() {
              const auto down_id = (i == 0) ? net.client->id() : net.relays[i - 1]->id();
              return relay->pathContext().GetByDownstream(down_id, hop_cfg.rxID) != nullptr;
            });
        CHECK_FALSE(still_present);
      }
    }
  }
}

TEST_CASE(
    "End-to-end 4-hop cascade duplicate PathID replay is rejected without clobbering live hop",
    "[path][e2e][cascade]")
{
  llarp::sodium::CryptoLibSodium crypto;
  llarp::CryptoManager crypto_mgr{&crypto};

  FourHopCascade net{1160};
  auto builder =
      std::make_shared<CascadeBuilder>(net.client.get(), 4, 4, net.client->logicActor());
  auto path = net.BuildAndEstablish(builder, *net.client);
  REQUIRE(path != nullptr);

  // Grab the original client->R1 RelayCommit wire bytes and replay them to R1.
  const auto xfers_before = net.mesh.TranscriptSnapshot();
  REQUIRE_FALSE(xfers_before.empty());
  REQUIRE(xfers_before[0].from_name == "client");
  REQUIRE(xfers_before[0].to_name == "R1");
  REQUIRE(xfers_before[0].msg_name == "RelayCommit");
  const auto replay_bytes = xfers_before[0].wire_bytes;
  const size_t before_replay = xfers_before.size();

  auto* sess = net.relays[0]->SessionFor(*net.client);
  const bool parsed = llarp::test::run_on(
      net.relays[0]->logicActor(), net.relays[0]->parser.ProcessFrom(sess, replay_bytes));
  CHECK(parsed);

  // R1 must reply directly to client with a RelayStatus (FAIL_DUPLICATE_HOP) and not forward to R2.
  const bool got_dup_status = net.mesh.PumpUntil([&net, before_replay]() {
    const auto xfers = net.mesh.TranscriptSnapshot();
    for (size_t i = before_replay; i < xfers.size(); ++i)
    {
      if (xfers[i].from_name == "R1" and xfers[i].to_name == "client"
          and xfers[i].msg_name == "RelayStatus")
        return true;
    }
    return false;
  });
  CHECK(got_dup_status);

  const auto xfers_after = net.mesh.TranscriptSnapshot();
  for (size_t i = before_replay; i < xfers_after.size(); ++i)
    CHECK_FALSE(xfers_after[i].msg_name == "RelayCommit");

  // Live TransitHop on R1 must still be intact and forward a fresh latency probe.
  const size_t before_ping = xfers_after.size();
  llarp::routing::PathLatencyMessage ping;
  ping.T = 7777;
  REQUIRE(llarp::test::run_on(
      net.client->logicActor(),
      path->SendRoutingMessage(llarp::routing::MessageView{ping}, net.client.get())));
  CHECK(net.mesh.PumpUntil(
      [&net, before_ping]() { return net.mesh.TranscriptSnapshot().size() >= before_ping + 8; }));
}

TEST_CASE(
    "End-to-end 4-hop cascade corrupted onion frames fail cleanly on forward and return legs",
    "[path][e2e][cascade]")
{
  llarp::sodium::CryptoLibSodium crypto;
  llarp::CryptoManager crypto_mgr{&crypto};

  SECTION("Corrupted RelayCommit frame between R1 and R2 stops cascade")
  {
    FourHopCascade net{1180};
    net.mesh.on_deliver = [](llarp::test::cascade::WireTransfer& xfer) {
      if (xfer.from_name == "R1" and xfer.to_name == "R2" and xfer.msg_name == "RelayCommit")
      {
        // Decode, corrupt the inner encrypted frame payload, and re-encode valid bencode.
        auto cursor = std::span<const byte_t>{xfer.wire_bytes};
        llarp::LR_CommitMessage msg;
        llarp::serialize::Decode(cursor, msg);
        auto frame_buf = msg.frames[0].Buffer();
        REQUIRE(frame_buf.size() > 64);
        frame_buf[64] ^= byte_t{0xff};
        std::array<byte_t, MAX_LINK_MSG_SIZE> raw{};
        auto out = std::span<byte_t>{raw};
        llarp::serialize::Encode(out, llarp::LinkMessageView{msg});
        const auto encoded = llarp::span_consumed(std::span<byte_t>{raw}, out);
        xfer.wire_bytes.assign(encoded.begin(), encoded.end());
      }
      return true;
    };

    auto builder =
        std::make_shared<CascadeBuilder>(net.client.get(), 4, 4, net.client->logicActor());
    auto hop_rcs = net.HopRCs();
    llarp::test::run_fn(net.client->logicActor(), [&builder, &hop_rcs]() {
      builder->Build(hop_rcs, llarp::path::ePathRoleAny);
    });
    net.mesh.PumpUntilIdle(60ms);

    const auto xfers = net.mesh.TranscriptSnapshot();
    for (const auto& xfer : xfers)
    {
      CHECK(xfer.to_name != "R3");
      CHECK(xfer.to_name != "R4");
    }
    const auto ready = llarp::test::run_fn(net.client->logicActor(), [&builder]() {
      return builder->PickEstablishedPath(llarp::path::ePathRoleAny);
    });
    CHECK(ready == nullptr);
  }

  SECTION("Corrupted RelayStatus frame between R3 and R2 causes client decrypt failure")
  {
    FourHopCascade net{1190};
    net.mesh.on_deliver = [](llarp::test::cascade::WireTransfer& xfer) {
      if (xfer.from_name == "R3" and xfer.to_name == "R2" and xfer.msg_name == "RelayStatus")
      {
        auto cursor = std::span<const byte_t>{xfer.wire_bytes};
        llarp::LR_StatusMessage msg;
        llarp::serialize::Decode(cursor, msg);
        auto frame_buf = msg.frames[0].Buffer();
        REQUIRE(frame_buf.size() > 64);
        frame_buf[64] ^= byte_t{0xff};
        std::array<byte_t, MAX_LINK_MSG_SIZE> raw{};
        auto out = std::span<byte_t>{raw};
        llarp::serialize::Encode(out, llarp::LinkMessageView{msg});
        const auto encoded = llarp::span_consumed(std::span<byte_t>{raw}, out);
        xfer.wire_bytes.assign(encoded.begin(), encoded.end());
      }
      return true;
    };

    auto builder =
        std::make_shared<CascadeBuilder>(net.client.get(), 4, 4, net.client->logicActor());
    auto hop_rcs = net.HopRCs();
    llarp::test::run_fn(net.client->logicActor(), [&builder, &hop_rcs]() {
      builder->Build(hop_rcs, llarp::path::ePathRoleAny);
    });

    const bool got_fail = net.mesh.PumpUntil([&builder]() {
      std::scoped_lock lock{builder->events_mtx};
      return not builder->failed_hops.empty();
    });
    REQUIRE(got_fail);
    const auto ready = llarp::test::run_fn(net.client->logicActor(), [&builder]() {
      return builder->PickEstablishedPath(llarp::path::ePathRoleAny);
    });
    CHECK(ready == nullptr);
  }
}

TEST_CASE(
    "End-to-end 4-hop cascade rejects disallowed transit and policy-blocked hops",
    "[path][e2e][cascade]")
{
  llarp::sodium::CryptoLibSodium crypto;
  llarp::CryptoManager crypto_mgr{&crypto};

  SECTION("Relay R3 with AllowTransit disabled rejects build")
  {
    FourHopCascade net{1200, {true, true, false, true}};
    auto builder =
        std::make_shared<CascadeBuilder>(net.client.get(), 4, 4, net.client->logicActor());
    auto hop_rcs = net.HopRCs();
    llarp::test::run_fn(net.client->logicActor(), [&builder, &hop_rcs]() {
      builder->Build(hop_rcs, llarp::path::ePathRoleAny);
    });
    net.mesh.PumpUntilIdle(60ms);

    const auto xfers = net.mesh.TranscriptSnapshot();
    for (const auto& xfer : xfers)
      CHECK(xfer.to_name != "R4");

    const auto ready = llarp::test::run_fn(net.client->logicActor(), [&builder]() {
      return builder->PickEstablishedPath(llarp::path::ePathRoleAny);
    });
    CHECK(ready == nullptr);
  }

  SECTION("Relay R2 with PathToRouterAllowed denied for R3 returns failure status")
  {
    FourHopCascade net{1210};
    net.relays[1]->denied_path_targets.insert(net.relays[2]->id());

    auto builder =
        std::make_shared<CascadeBuilder>(net.client.get(), 4, 4, net.client->logicActor());
    auto hop_rcs = net.HopRCs();
    llarp::test::run_fn(net.client->logicActor(), [&builder, &hop_rcs]() {
      builder->Build(hop_rcs, llarp::path::ePathRoleAny);
    });

    const bool got_fail = net.mesh.PumpUntil([&builder]() {
      std::scoped_lock lock{builder->events_mtx};
      return not builder->failed_hops.empty();
    });
    REQUIRE(got_fail);
    {
      std::scoped_lock lock{builder->events_mtx};
      CHECK(builder->failed_hops[0].second == net.relays[2]->id());
    }
    const auto xfers = net.mesh.TranscriptSnapshot();
    for (const auto& xfer : xfers)
    {
      CHECK(xfer.to_name != "R3");
      CHECK(xfer.to_name != "R4");
    }
  }
}

TEST_CASE(
    "End-to-end 4-hop cascade build timeout and shortened hop lifetime expire cleanly across all "
    "relays",
    "[path][e2e][cascade]")
{
  llarp::sodium::CryptoLibSodium crypto;
  llarp::CryptoManager crypto_mgr{&crypto};

  SECTION("Stalled build times out on client and ExpirePaths reaps orphaned transit hops")
  {
    FourHopCascade net{1220};
    // Silently blackhole RelayCommit between R2 and R3.
    net.mesh.on_deliver = [](llarp::test::cascade::WireTransfer& xfer) {
      return not(xfer.from_name == "R2" and xfer.to_name == "R3" and xfer.msg_name == "RelayCommit");
    };

    auto builder =
        std::make_shared<CascadeBuilder>(net.client.get(), 4, 4, net.client->logicActor());
    auto hop_rcs = net.HopRCs();
    auto path = llarp::test::run_fn(net.client->logicActor(), [&builder, &hop_rcs]() {
      return builder->StartBuild(hop_rcs, llarp::path::ePathRoleAny, llarp::path::default_lifetime);
    });
    REQUIRE(path != nullptr);

    // Wait until R1 and R2 have installed their transit hops and R2->R3 was dropped.
    REQUIRE(net.mesh.PumpUntil([&net]() {
      const auto xfers = net.mesh.TranscriptSnapshot();
      for (const auto& xfer : xfers)
      {
        if (xfer.from_name == "R2" and xfer.to_name == "R3" and xfer.msg_name == "RelayCommit")
          return true;
      }
      return false;
    }));
    net.mesh.PumpUntilIdle();

    // Advance simulated clock past build_timeout and tick client's path.
    net.loop->nowMs.fetch_add(std::chrono::milliseconds{llarp::path::build_timeout + 2s}.count());
    llarp::test::run_on(
        net.client->logicActor(), path->Tick(net.loop->time_now(), net.client.get()));
    CHECK(path->Status() == llarp::path::ePathExpired);

    // Advance past hop lifetime and expire transit hops on R1 and R2.
    net.loop->nowMs.fetch_add(
        std::chrono::milliseconds{llarp::path::default_lifetime + 10s}.count());
    for (size_t i = 0; i < 2; ++i)
    {
      llarp::test::run_on(
          net.relays[i]->logicActor(),
          net.relays[i]->pathContext().ExpirePaths(net.loop->time_now()));
      const bool present = llarp::test::run_fn(
          net.relays[i]->logicActor(), [&relay = net.relays[i], &hop_cfg = path->hops[i], i, &net]() {
            const auto down_id = (i == 0) ? net.client->id() : net.relays[i - 1]->id();
            return relay->pathContext().GetByDownstream(down_id, hop_cfg.rxID) != nullptr;
          });
      CHECK_FALSE(present);
    }
  }

  SECTION("Shortened 30s hop lifetime expires on client and all 4 relays")
  {
    FourHopCascade net{1230};
    auto builder =
        std::make_shared<CascadeBuilder>(net.client.get(), 4, 4, net.client->logicActor());
    auto path = net.BuildAndEstablish(builder, *net.client, llarp::path::ePathRoleAny, 30s);
    REQUIRE(path != nullptr);
    CHECK(path->IsReady());

    // Advance simulated time past the 30s lifetime + grace window.
    net.loop->nowMs.fetch_add(std::chrono::milliseconds{45s}.count());
    const auto expired_now = net.loop->time_now();

    llarp::test::run_on(net.client->logicActor(), builder->ExpirePaths(expired_now, net.client.get()));
    const auto remaining_client = llarp::test::run_fn(net.client->logicActor(), [&builder]() {
      return builder->NumPaths();
    });
    CHECK(remaining_client == 0);

    for (size_t i = 0; i < 4; ++i)
    {
      llarp::test::run_on(
          net.relays[i]->logicActor(), net.relays[i]->pathContext().ExpirePaths(expired_now));
      const bool present = llarp::test::run_fn(
          net.relays[i]->logicActor(), [&relay = net.relays[i], &hop_cfg = path->hops[i], i, &net]() {
            const auto down_id = (i == 0) ? net.client->id() : net.relays[i - 1]->id();
            return relay->pathContext().GetByDownstream(down_id, hop_cfg.rxID) != nullptr;
          });
      CHECK_FALSE(present);
    }
  }
}
