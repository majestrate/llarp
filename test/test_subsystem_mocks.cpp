#include <actor_test_util.hpp>
#include <llarp/crypto/crypto_libsodium.hpp>
#include <llarp/messages/discard.hpp>
#include <llarp/routing/path_latency_message.hpp>
#include <llarp/service/protocol.hpp>
#include <mocks/mock_hop_handler.hpp>
#include <mocks/mock_link.hpp>
#include <mocks/mock_route_manager.hpp>
#include <mocks/mock_router_subsystems.hpp>
#include <mocks/mock_routing_handler.hpp>
#include <mocks/mock_service.hpp>

#include <catch2/catch.hpp>

TEST_CASE("Subsystem mocks implement and record calls across all abstract interfaces", "[mocks]")
{
  llarp::runtime::Actor actor;

  SECTION("MockHopHandler")
  {
    llarp::PathID_t rxid;
    rxid.Fill(0x11);
    mocks::MockHopHandler hop{rxid};
    llarp::path::IHopHandler& iface = hop;

    CHECK(iface.RXID() == rxid);
    CHECK_FALSE(iface.Expired(100s));
    hop.is_expired = true;
    CHECK(iface.Expired(100s));

    llarp::routing::PathLatencyMessage lat;
    CHECK(llarp::test::run_on(
        actor, iface.SendRoutingMessageWithFlags(llarp::routing::MessageView{lat}, nullptr, 0x03)));
    CHECK(hop.send_routing_count == 1);
    CHECK(hop.last_tunnel_flags == 0x03);

    llarp::TunnelNonce nonce{};
    nonce.fill(0x22);
    CHECK(llarp::test::run_on(
        actor, iface.HandleUpstream({byte_t{1}, byte_t{2}}, nonce, nullptr, 1)));
    CHECK(llarp::test::run_on(
        actor, iface.HandleDownstream({byte_t{3}}, nonce, nullptr, 1)));
    REQUIRE(hop.upstream_events.size() == 1);
    REQUIRE(hop.downstream_events.size() == 1);

    std::array<llarp::EncryptedFrame, 8> frames{};
    CHECK(llarp::test::run_on(actor, iface.HandleLRSM(7, frames, nullptr)));
    REQUIRE(hop.lrsm_statuses == std::vector<uint64_t>{7});
  }

  SECTION("MockAuthPolicy and MockDataHandler")
  {
    llarp::sodium::CryptoLibSodium crypto;
    llarp::CryptoManager crypto_mgr{&crypto};

    mocks::MockAuthPolicy auth;
    llarp::service::IAuthPolicy& auth_iface = auth;
    auto msg = std::make_shared<llarp::service::ProtocolMessage>();
    msg->tag.Fill(0x41);
    auth.pending_tags.insert(msg->tag);
    CHECK(auth_iface.AsyncAuthPending(msg->tag));

    const auto res = llarp::test::run_on(actor, auth_iface.AuthenticateAsync(msg));
    CHECK(res.code == llarp::service::AuthResultCode::eAuthAccepted);
    CHECK(auth.authenticated_msgs.size() == 1);

    mocks::MockDataHandler data;
    llarp::service::IDataHandler& data_iface = data;
    llarp::SharedSecret secret{};
    secret.Fill(0x55);
    data_iface.PutCachedSessionKeyFor(msg->tag, secret);
    CHECK(data_iface.HasConvoTag(msg->tag));

    llarp::SharedSecret got_secret{};
    REQUIRE(data_iface.GetCachedSessionKeyFor(msg->tag, got_secret));
    CHECK(got_secret == secret);

    llarp::SecretKey sk;
    llarp::SecretKey ek;
    crypto.identity_keygen(sk);
    crypto.encryption_keygen(ek);
    llarp::service::ServiceInfo si;
    REQUIRE(si.Update(sk.toPublic(), ek.toPublic()));
    data_iface.PutSenderFor(msg->tag, si, /*inbound=*/true);
    CHECK(data_iface.HasInboundConvo(si.Addr()));
    CHECK_FALSE(data_iface.HasOutboundConvo(si.Addr()));

    data_iface.ConvoTagTX(msg->tag);
    data_iface.ConvoTagRX(msg->tag);
    CHECK(data.tx_counts[msg->tag] == 1);
    CHECK(data.rx_counts[msg->tag] == 1);

    data_iface.RemoveConvoTag(msg->tag);
    CHECK_FALSE(data_iface.HasConvoTag(msg->tag));
  }

  SECTION("MockOutboundMessageHandler and MockOutboundSessionMaker")
  {
    mocks::MockOutboundMessageHandler omh;
    llarp::IOutboundMessageHandler& omh_iface = omh;

    llarp::RouterID remote;
    remote.Fill(0x61);
    llarp::DiscardMessage discard;
    const auto status = llarp::test::run_on(
        actor, omh_iface.QueueMessage(remote, llarp::LinkMessageView{discard}));
    CHECK(status == llarp::SendStatus::Success);
    CHECK(omh.queued_remotes.size() == 1);

    omh_iface.TriggerPump();
    llarp::test::run_on(actor, omh_iface.Pump());
    CHECK(omh.trigger_pump_count == 1);
    CHECK(omh.pump_count == 1);

    llarp::PathID_t pid;
    pid.Fill(0x62);
    llarp::test::run_on(actor, omh_iface.RemovePath(pid));
    REQUIRE(omh.removed_paths == std::vector<llarp::PathID_t>{pid});

    mocks::MockOutboundSessionMaker osm;
    llarp::IOutboundSessionMaker& osm_iface = osm;
    osm_iface.MakeSessionTo(remote);
    CHECK(llarp::test::run_on(actor, osm_iface.HavePendingSessionTo(remote)));
    CHECK(
        llarp::test::run_on(actor, osm_iface.CreateSessionTo(remote))
        == llarp::SessionResult::Establish);
    CHECK(osm.created_routers.size() == 1);
  }

  SECTION("MockLinkManager")
  {
    mocks::MockLinkManager lm;
    llarp::ILinkManager& lm_iface = lm;

    llarp::RouterID peer;
    peer.Fill(0x71);
    llarp::RouterContact rc;
    rc.pubkey = llarp::PubKey{peer.as_array()};
    lm.session_is_client[peer] = false;
    lm.outbound_sessions.insert(peer);
    lm.connected_routers[peer] = rc;

    CHECK(llarp::test::run_on(actor, lm_iface.HasSessionTo(peer)));
    CHECK(llarp::test::run_on(actor, lm_iface.HasOutboundSessionTo(peer)));
    CHECK(llarp::test::run_on(actor, lm_iface.SessionIsClient(peer)) == false);
    CHECK(lm_iface.CachedConnectedRouters() == 1);
    CHECK(lm_iface.CachedConnectedClients() == 0);

    const auto sent = llarp::test::run_on(
        actor, lm_iface.SendTo(peer, llarp::ILinkSession::Message_t{byte_t{0xAA}}, 5));
    CHECK(sent == llarp::ILinkSession::DeliveryStatus::eDeliverySuccess);
    REQUIRE(lm.sent_messages.size() == 1);
    CHECK(lm.sent_messages[0].priority == 5);

    llarp::test::run_on(actor, lm_iface.DeregisterPeer(peer));
    CHECK_FALSE(llarp::test::run_on(actor, lm_iface.HasSessionTo(peer)));
  }

  SECTION("MockRouteManager and MockPacketSink")
  {
    mocks::MockRouteManager rm;
    llarp::vpn::IRouteManager& rm_iface = rm;
    const auto ip = llarp::net::ExpandV4(llarp::net::ipaddr_ipv4_bits(1, 1, 1, 1));
    const auto gw = llarp::net::ExpandV4(llarp::net::ipaddr_ipv4_bits(192, 168, 1, 1));
    rm_iface.AddRoute(ip, gw);
    rm_iface.DelRoute(ip, gw);
    CHECK(rm.added_routes.size() == 1);
    CHECK(rm.deleted_routes.size() == 1);

    mocks::MockPacketSink sink;
    llarp::vpn::IPacketSink& sink_iface = sink;
    const std::array<byte_t, 3> p1{byte_t{1}, byte_t{2}, byte_t{3}};
    const std::array<std::span<const byte_t>, 1> batch{p1};
    CHECK(llarp::test::run_on(actor, sink_iface.WritePackets(batch)));
    REQUIRE(sink.written_packets.size() == 1);
    CHECK(sink.written_packets[0] == std::vector<byte_t>{byte_t{1}, byte_t{2}, byte_t{3}});
  }
}
