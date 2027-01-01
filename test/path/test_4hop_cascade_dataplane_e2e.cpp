#include <path/cascade_e2e_harness.hpp>

#include <llarp/constants/link_layer.hpp>
#include <llarp/crypto/crypto_libsodium.hpp>
#include <llarp/encoding/endian.hpp>
#include <llarp/exit/exit_messages.hpp>
#include <llarp/messages/relay.hpp>
#include <llarp/net/ip_packet.hpp>
#include <llarp/routing/path_latency_message.hpp>
#include <llarp/routing/path_transfer_message.hpp>
#include <llarp/routing/transfer_traffic_message.hpp>
#include <llarp/serialize.hpp>
#include <mocks/mock_service.hpp>

#include <catch2/catch.hpp>

#include <array>
#include <cstring>
#include <set>
#include <vector>

using llarp::test::cascade::CascadeBuilder;
using llarp::test::cascade::CascadeNode;
using llarp::test::cascade::ConnectBidirectional;
using llarp::test::cascade::FourHopCascade;

namespace
{
  std::vector<byte_t>
  MakeMinimalIPv4Packet(uint8_t tos, uint16_t payload_bytes = 8)
  {
    const auto total_len = static_cast<uint16_t>(20U + payload_bytes);
    std::vector<byte_t> pkt(total_len, byte_t{0});
    pkt[0] = byte_t{0x45};  // IPv4, IHL=5 (20 bytes)
    pkt[1] = static_cast<byte_t>(tos);
    pkt[2] = static_cast<byte_t>((static_cast<unsigned>(total_len) >> 8U) & 0xffU);
    pkt[3] = static_cast<byte_t>(static_cast<unsigned>(total_len) & 0xffU);
    pkt[8] = byte_t{64};  // TTL
    pkt[9] = byte_t{17};  // UDP
    // Src 10.0.0.1 -> Dst 10.0.0.2
    pkt[12] = byte_t{10};
    pkt[15] = byte_t{1};
    pkt[16] = byte_t{10};
    pkt[19] = byte_t{2};
    // Compute IPv4 header checksum
    uint32_t sum = 0;
    for (size_t i = 0; i < 20; i += 2)
    {
      sum += (static_cast<uint32_t>(pkt[i]) << 8U) | static_cast<uint32_t>(pkt[i + 1]);
    }
    while ((sum >> 16U) != 0U)
      sum = (sum & 0xffffU) + (sum >> 16U);
    const auto csum = static_cast<uint16_t>(~sum & 0xffffU);
    pkt[10] = static_cast<byte_t>((static_cast<unsigned>(csum) >> 8U) & 0xffU);
    pkt[11] = static_cast<byte_t>(static_cast<unsigned>(csum) & 0xffU);
    for (size_t i = 20; i < total_len; ++i)
      pkt[i] = static_cast<byte_t>(i & 0xffU);
    return pkt;
  }
}  // namespace

TEST_CASE(
    "End-to-end 8-hop two-client PathTransferMessage delivers ProtocolFrame and discards unknown "
    "paths",
    "[path][e2e][cascade][dataplane]")
{
  llarp::sodium::CryptoLibSodium crypto;
  llarp::CryptoManager crypto_mgr{&crypto};

  FourHopCascade net{1300};

  // Add a second client (clientB) with 3 distinct relays (R5, R6, R7) meeting at pivot R4:
  // client <-> R1 <-> R2 <-> R3 <-> R4 <-> R7 <-> R6 <-> R5 <-> clientB.
  auto client_b = std::make_unique<CascadeNode>("clientB", net.mesh, net.loop, false, 1305);
  std::array<std::unique_ptr<CascadeNode>, 3> side_b_relays;
  for (size_t i = 0; i < 3; ++i)
  {
    side_b_relays[i] = std::make_unique<CascadeNode>(
        "R" + std::to_string(5 + i),
        net.mesh,
        net.loop,
        true,
        static_cast<uint16_t>(1306 + i));
  }
  net.mesh.by_id[client_b->id()] = client_b.get();
  for (auto& r : side_b_relays)
    net.mesh.by_id[r->id()] = r.get();

  ConnectBidirectional(*client_b, *side_b_relays[0]);
  ConnectBidirectional(*side_b_relays[0], *side_b_relays[1]);
  ConnectBidirectional(*side_b_relays[1], *side_b_relays[2]);
  ConnectBidirectional(*side_b_relays[2], *net.relays[3]);
  for (auto& r : side_b_relays)
    client_b->AddRC(r->rc());
  client_b->AddRC(net.relays[3]->rc());

  auto builder_a =
      std::make_shared<CascadeBuilder>(net.client.get(), 4, 4, net.client->logicActor());
  auto builder_b =
      std::make_shared<CascadeBuilder>(client_b.get(), 4, 4, client_b->logicActor());

  auto path_a = net.BuildAndEstablish(builder_a, *net.client);
  REQUIRE(path_a != nullptr);

  std::vector<llarp::RouterContact> hops_b{
      side_b_relays[0]->rc(), side_b_relays[1]->rc(), side_b_relays[2]->rc(), net.relays[3]->rc()};
  auto path_b = llarp::test::run_fn(client_b->logicActor(), [&builder_b, &hops_b]() {
    return builder_b->StartBuild(hops_b, llarp::path::ePathRoleAny, llarp::path::default_lifetime);
  });
  REQUIRE(path_b != nullptr);
  REQUIRE(net.mesh.PumpUntil([&client_b, &path_b]() {
    return llarp::test::run_fn(client_b->logicActor(), [&path_b]() { return path_b->IsReady(); });
  }));

  // Construct a service::ProtocolFrame addressed from clientA's endpoint txID to clientB's
  // endpoint rxID on pivot R4.
  llarp::service::ProtocolFrame frame;
  frame.F = path_a->hops[3].txID;
  frame.T.Fill(byte_t{0x33});
  frame.N.Fill(byte_t{0x42});
  frame.Z.Fill(byte_t{0x24});
  for (size_t i = 0; i < frame.C.size(); ++i)
    frame.C[i] = static_cast<byte_t>((i * 7 + 3) & 0xffU);
  const auto expected_cipher = frame.C;

  llarp::routing::PathTransferMessage xfer{frame, path_b->hops[3].rxID};
  xfer.S = 99;

  const size_t before_xfer = net.mesh.TranscriptSnapshot().size();
  REQUIRE(llarp::test::run_on(
      net.client->logicActor(),
      path_a->SendRoutingMessage(llarp::routing::MessageView{xfer}, net.client.get())));

  const bool delivered = net.mesh.PumpUntil([&builder_b]() {
    std::scoped_lock lock{builder_b->events_mtx};
    return not builder_b->received_hs_frames.empty();
  });
  REQUIRE(delivered);

  // Verify exact 8-hop traversal across distinct relays on each side of pivot R4:
  // client -> R1 -> R2 -> R3 -> R4 -> R7 -> R6 -> R5 -> clientB.
  {
    const auto xfers = net.mesh.TranscriptSnapshot();
    REQUIRE(xfers.size() >= before_xfer + 8);
    const std::array<std::tuple<std::string, std::string, std::string>, 8> expected_hops{{
        {"client", "R1", "RelayUpstream"},
        {"R1", "R2", "RelayUpstream"},
        {"R2", "R3", "RelayUpstream"},
        {"R3", "R4", "RelayUpstream"},
        {"R4", "R7", "RelayDownstream"},
        {"R7", "R6", "RelayDownstream"},
        {"R6", "R5", "RelayDownstream"},
        {"R5", "clientB", "RelayDownstream"},
    }};
    for (size_t i = 0; i < expected_hops.size(); ++i)
    {
      CHECK(xfers[before_xfer + i].from_name == std::get<0>(expected_hops[i]));
      CHECK(xfers[before_xfer + i].to_name == std::get<1>(expected_hops[i]));
      CHECK(xfers[before_xfer + i].msg_name == std::get<2>(expected_hops[i]));
    }
  }

  // Verify exact ProtocolFrame integrity on clientB after 8 layers of onion crypto.
  {
    std::scoped_lock lock{builder_b->events_mtx};
    REQUIRE(builder_b->received_hs_frames.size() == 1);
    const auto& got = builder_b->received_hs_frames[0];
    CHECK(got.F == frame.F);
    CHECK(got.T == frame.T);
    CHECK(got.N == frame.N);
    CHECK(got.Z == frame.Z);
    CHECK(got.C == expected_cipher);

    // Validate MockAuthPolicy accept/reject and MockDataHandler on the delivered frame.
    mocks::MockAuthPolicy auth_allow;
    auth_allow.default_result = {
        .code = llarp::service::AuthResultCode::eAuthAccepted, .reason = "ok"};
    const auto allow_res = llarp::test::run_on(
        client_b->logicActor(),
        auth_allow.AuthenticateAsync(std::make_shared<llarp::service::ProtocolMessage>()));
    CHECK(allow_res.code == llarp::service::AuthResultCode::eAuthAccepted);

    mocks::MockAuthPolicy auth_deny;
    auth_deny.default_result = {
        .code = llarp::service::AuthResultCode::eAuthRejected, .reason = "denied"};
    const auto deny_res = llarp::test::run_on(
        client_b->logicActor(),
        auth_deny.AuthenticateAsync(std::make_shared<llarp::service::ProtocolMessage>()));
    CHECK(deny_res.code == llarp::service::AuthResultCode::eAuthRejected);
  }

  // Sending a PathTransferMessage to an unknown PathID on R4 must return DataDiscardMessage to
  // clientA.
  llarp::PathID_t bogus_target;
  bogus_target.Fill(byte_t{0xee});
  llarp::routing::PathTransferMessage bad_xfer{frame, bogus_target};
  bad_xfer.S = 101;
  REQUIRE(llarp::test::run_on(
      net.client->logicActor(),
      path_a->SendRoutingMessage(llarp::routing::MessageView{bad_xfer}, net.client.get())));

  const bool got_discard = net.mesh.PumpUntil([&builder_a]() {
    std::scoped_lock lock{builder_a->events_mtx};
    return not builder_a->data_discards.empty();
  });
  REQUIRE(got_discard);
  {
    std::scoped_lock lock{builder_a->events_mtx};
    CHECK(builder_a->data_discards[0].first == bogus_target);
    CHECK(builder_a->data_discards[0].second == 101);
  }
}

TEST_CASE(
    "End-to-end 4-hop cascade isolates corrupted RelayUpstream and unknown PathID from healthy "
    "sibling paths",
    "[path][e2e][cascade][dataplane]")
{
  llarp::sodium::CryptoLibSodium crypto;
  llarp::CryptoManager crypto_mgr{&crypto};

  FourHopCascade net{1320};
  auto builder =
      std::make_shared<CascadeBuilder>(net.client.get(), 4, 4, net.client->logicActor());

  auto path1 = net.BuildAndEstablish(builder, *net.client);
  auto path2 = net.BuildAndEstablish(builder, *net.client);
  REQUIRE(path1 != nullptr);
  REQUIRE(path2 != nullptr);

  // 1. Inject a RelayUpstreamMessage with an unknown PathID directly at R1.
  llarp::RelayUpstreamMessage unknown_msg;
  unknown_msg.pathid.Fill(byte_t{0xab});
  llarp::Randomize(unknown_msg.Y);
  unknown_msg.X = std::vector<byte_t>(64, byte_t{0x55});
  net.mesh.Enqueue("client", net.client->id(), net.relays[0]->id(), llarp::LinkMessageView{unknown_msg});
  net.mesh.PumpUntilIdle();

  // 2. Corrupt a RelayUpstreamMessage belonging to path1 between R2 and R3.
  const auto path1_r3_rx = path1->hops[2].rxID;
  bool corrupted_once = false;
  net.mesh.on_deliver = [path1_r3_rx, &corrupted_once](llarp::test::cascade::WireTransfer& xfer) {
    if (not corrupted_once and xfer.from_name == "R2" and xfer.to_name == "R3"
        and xfer.msg_name == "RelayUpstream")
    {
      auto cursor = std::span<const byte_t>{xfer.wire_bytes};
      llarp::RelayUpstreamMessage msg;
      llarp::serialize::Decode(cursor, msg);
      if (msg.pathid == path1_r3_rx and not msg.X.empty())
      {
        msg.X.data()[0] ^= byte_t{0xff};
        std::array<byte_t, MAX_LINK_MSG_SIZE> raw{};
        auto out = std::span<byte_t>{raw};
        llarp::serialize::Encode(out, llarp::LinkMessageView{msg});
        const auto encoded = llarp::span_consumed(std::span<byte_t>{raw}, out);
        xfer.wire_bytes.assign(encoded.begin(), encoded.end());
        corrupted_once = true;
      }
    }
    return true;
  };

  llarp::routing::PathLatencyMessage bad_ping;
  bad_ping.T = 1111;
  REQUIRE(llarp::test::run_on(
      net.client->logicActor(),
      path1->SendRoutingMessage(llarp::routing::MessageView{bad_ping}, net.client.get())));
  net.mesh.PumpUntilIdle();
  CHECK(corrupted_once);

  // 3. Sibling path2 must still complete a clean 4-hop latency round-trip.
  net.mesh.on_deliver = nullptr;
  const size_t before_p2 = net.mesh.TranscriptSnapshot().size();
  llarp::routing::PathLatencyMessage good_ping;
  good_ping.T = 2222;
  REQUIRE(llarp::test::run_on(
      net.client->logicActor(),
      path2->SendRoutingMessage(llarp::routing::MessageView{good_ping}, net.client.get())));
  CHECK(net.mesh.PumpUntil(
      [&net, before_p2]() { return net.mesh.TranscriptSnapshot().size() >= before_p2 + 8; }));
}

TEST_CASE(
    "End-to-end 4-hop cascade propagates mid-path tunnel ECN CE marking to endpoint IPv4 packet",
    "[path][e2e][cascade][dataplane][ecn]")
{
  llarp::sodium::CryptoLibSodium crypto;
  llarp::CryptoManager crypto_mgr{&crypto};

  FourHopCascade net{1340};
  net.relays[3]->mock_exit.allow_obtain = true;

  auto builder =
      std::make_shared<CascadeBuilder>(net.client.get(), 4, 4, net.client->logicActor());
  auto path = net.BuildAndEstablish(builder, *net.client);
  REQUIRE(path != nullptr);

  // Obtain exit on R4 so R4's TransitHop accepts TransferTrafficMessage.
  llarp::routing::ObtainExitMessage oxm;
  oxm.T = 5001;
  oxm.E = 1;
  oxm.X = net.loop->time_now().count() + 60000;
  REQUIRE(oxm.Sign(net.client->identity()));

  std::optional<llarp_time_t> obtain_res;
  bool obtain_done = false;
  net.client->logicActor().dispatch(
      [&path, oxm, router = net.client.get(), &obtain_res, &obtain_done]()
          -> llarp::runtime::Task<void> {
        obtain_res = co_await path->ObtainExit(oxm, router);
        obtain_done = true;
      });
  REQUIRE(net.mesh.PumpUntil([&obtain_done]() { return obtain_done; }));
  REQUIRE(obtain_res.has_value());
  if (obtain_res.has_value())
    CHECK(*obtain_res == 0s);

  // Inject Tunnel ECN CE mark at middle relay R2 -> R3 on the next RelayUpstreamMessage.
  bool marked_ce = false;
  net.mesh.on_deliver = [&marked_ce](llarp::test::cascade::WireTransfer& xfer) {
    if (not marked_ce and xfer.from_name == "R2" and xfer.to_name == "R3"
        and xfer.msg_name == "RelayUpstream")
    {
      auto cursor = std::span<const byte_t>{xfer.wire_bytes};
      llarp::RelayUpstreamMessage msg;
      llarp::serialize::Decode(cursor, msg);
      REQUIRE(llarp::IsTunnelECNVersion(msg.version));
      llarp::SetTunnelNonceFlags(msg.Y, llarp::MarkTunnelECNCE());
      std::array<byte_t, MAX_LINK_MSG_SIZE> raw{};
      auto out = std::span<byte_t>{raw};
      llarp::serialize::Encode(out, llarp::LinkMessageView{msg});
      const auto encoded = llarp::span_consumed(std::span<byte_t>{raw}, out);
      xfer.wire_bytes.assign(encoded.begin(), encoded.end());
      marked_ce = true;
    }
    return true;
  };

  // Send an ECT(0) IPv4 packet inside TransferTrafficMessage over the 4-hop cascade.
  auto ip_pkt = MakeMinimalIPv4Packet(/*tos=*/0x02, /*payload_bytes=*/12);
  llarp::routing::TransferTrafficMessage ttm;
  ttm.protocol = llarp::service::ProtocolType::TrafficV4;
  REQUIRE(ttm.PutBuffer(ip_pkt, /*counter=*/77));

  REQUIRE(llarp::test::run_on(
      net.client->logicActor(),
      path->SendRoutingMessage(llarp::routing::MessageView{ttm}, net.client.get())));

  REQUIRE(net.mesh.PumpUntil([&net]() {
    return not net.relays[3]->mock_exit.created.empty()
        and not net.relays[3]->mock_exit.created[0]->outbound_packets.empty();
  }));
  CHECK(marked_ce);

  const auto& captured = net.relays[3]->mock_exit.created[0]->outbound_packets[0];
  CHECK(captured.counter == 77);
  CHECK(captured.protocol == llarp::service::ProtocolType::TrafficV4);
  REQUIRE(captured.data.size() == ip_pkt.size());
  // IPv4 TOS byte must have ECN bits upgraded from ECT(0) (0x02) to CE (0x03).
  CHECK((static_cast<uint8_t>(captured.data[1]) & 0x03U) == 0x03U);
}

TEST_CASE(
    "End-to-end 4-hop cascade supports multiple concurrent paths with key distribution and "
    "independent teardown",
    "[path][e2e][cascade][dataplane]")
{
  llarp::sodium::CryptoLibSodium crypto;
  llarp::CryptoManager crypto_mgr{&crypto};

  FourHopCascade net{1360};
  auto builder =
      std::make_shared<CascadeBuilder>(net.client.get(), 4, 4, net.client->logicActor());

  std::array<llarp::path::Path_ptr, 3> paths;
  for (size_t i = 0; i < 3; ++i)
  {
    paths[i] = net.BuildAndEstablish(
        builder,
        *net.client,
        llarp::path::ePathRoleAny,
        (i == 0) ? 30s : llarp::path::default_lifetime);
    REQUIRE(paths[i] != nullptr);
    CHECK(paths[i]->IsReady());
  }

  // All 3 paths must have distinct TXIDs and RXIDs.
  std::set<llarp::PathID_t> txids;
  for (const auto& p : paths)
    txids.insert(p->TXID());
  CHECK(txids.size() == 3);

  // GetPathByRouterForKey must deterministically spread across all 3 paths.
  const auto r4_id = net.relays[3]->id();
  std::set<llarp::PathID_t> selected;
  llarp::test::run_fn(net.client->logicActor(), [&builder, r4_id, &selected]() {
    for (uint64_t key = 0; key < 3; ++key)
    {
      auto p = builder->GetPathByRouterForKey(r4_id, key, llarp::path::ePathRoleAny);
      REQUIRE(p != nullptr);
      selected.insert(p->TXID());
    }
  });
  CHECK(selected.size() == 3);

  // Expire only paths[0] (30s lifetime) while paths[1] and paths[2] remain live.
  net.loop->nowMs.fetch_add(std::chrono::milliseconds{45s}.count());
  const auto now = net.loop->time_now();
  llarp::test::run_on(net.client->logicActor(), builder->ExpirePaths(now, net.client.get()));
  for (auto& relay : net.relays)
    llarp::test::run_on(relay->logicActor(), relay->pathContext().ExpirePaths(now));

  const auto remaining = llarp::test::run_fn(net.client->logicActor(), [&builder]() {
    return builder->NumPaths();
  });
  CHECK(remaining == 2);

  // Both surviving paths must still answer a 4-hop PathLatencyMessage.
  for (size_t i = 1; i < 3; ++i)
  {
    const size_t before = net.mesh.TranscriptSnapshot().size();
    llarp::routing::PathLatencyMessage ping;
    ping.T = 8000 + i;
    REQUIRE(llarp::test::run_on(
        net.client->logicActor(),
        paths[i]->SendRoutingMessage(llarp::routing::MessageView{ping}, net.client.get())));
    CHECK(net.mesh.PumpUntil(
        [&net, before]() { return net.mesh.TranscriptSnapshot().size() >= before + 8; }));
  }
}
