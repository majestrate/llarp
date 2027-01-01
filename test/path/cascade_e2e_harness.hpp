#pragma once

#include <actor_test_util.hpp>
#include <llarp/dht/messages/gotintro.hpp>
#include <llarp/dht/messages/gotname.hpp>
#include <llarp/dht/messages/gotrouter.hpp>
#include <llarp/exit/context.hpp>
#include <llarp/exit/endpoint.hpp>
#include <llarp/handlers/exit.hpp>
#include <llarp/messages/link_message_parser.hpp>
#include <llarp/path/pathbuilder.hpp>
#include <llarp/service/protocol.hpp>
#include <mocks/mock_link.hpp>
#include <mocks/mock_router_subsystems.hpp>
#include <test_router_harness.hpp>

#include <array>
#include <chrono>
#include <deque>
#include <functional>
#include <map>
#include <memory>
#include <mutex>
#include <set>
#include <string>
#include <thread>
#include <tuple>
#include <utility>
#include <vector>

namespace llarp::test::cascade
{
  struct WireTransfer
  {
    std::string from_name;
    std::string to_name;
    llarp::RouterID from_id;
    llarp::RouterID to_id;
    std::string msg_name;
    std::vector<byte_t> wire_bytes;
  };

  struct CascadeNode;

  struct CascadeMesh
  {
    std::shared_ptr<llarp::test::FakeEventLoop> loop;
    std::mutex mtx;
    std::deque<WireTransfer> pending;
    std::vector<WireTransfer> transcript;
    std::map<llarp::RouterID, CascadeNode*> by_id;

    /// Optional delivery hook invoked right before parsing a wire transfer on `dst`.
    /// Return false to drop the transfer (simulating a blackhole/packet loss), or mutate
    /// `xfer.wire_bytes` in place before returning true.
    std::function<bool(WireTransfer&)> on_deliver;

    explicit CascadeMesh(std::shared_ptr<llarp::test::FakeEventLoop> loop_ptr);

    void
    Enqueue(
        std::string from_name,
        llarp::RouterID from_id,
        llarp::RouterID to_id,
        const llarp::LinkMessageView& msg);

    std::vector<WireTransfer>
    TranscriptSnapshot();

    /// Delivers a single pending wire transfer if one is queued.
    bool
    DeliverOne();

    /// Drains all in-flight wire transfers across the cascade until `predicate()` returns true
    /// or `timeout` elapses.
    template <typename Pred>
    bool
    PumpUntil(Pred&& predicate, std::chrono::milliseconds timeout = 5s)
    {
      const auto deadline = std::chrono::steady_clock::now() + timeout;
      while (std::chrono::steady_clock::now() < deadline)
      {
        if (DeliverOne())
          continue;
        if (predicate())
          return true;
        std::this_thread::sleep_for(2ms);
      }
      return predicate();
    }

    /// Drains pending transfers until the queue stays empty for `quiet_window`.
    void
    PumpUntilIdle(
        std::chrono::milliseconds quiet_window = 25ms, std::chrono::milliseconds timeout = 3s);
  };

  struct CapturedExitPacket
  {
    llarp::PathID_t txid;
    std::vector<byte_t> data;
    uint64_t counter{0};
    llarp::service::ProtocolType protocol{llarp::service::ProtocolType::TrafficV4};
  };

  struct MockExitEndpoint final : public llarp::exit::Endpoint
  {
    llarp::PubKey remote_pk;
    bool closed{false};
    std::vector<llarp::PathID_t> updated_paths;
    std::vector<CapturedExitPacket> outbound_packets;
    std::function<void(const llarp::PathID_t&, MockExitEndpoint*)> on_path_updated;

    MockExitEndpoint(
        const llarp::PubKey& remote_ident, llarp::handlers::ExitEndpoint* parent_holder);

    void
    Close() override;

    bool
    QueueOutboundTraffic(
        llarp::PathID_t txid,
        std::vector<byte_t> data,
        uint64_t counter,
        llarp::service::ProtocolType t) override;

    bool
    UpdateLocalPath(const llarp::PathID_t& next_path) override;

    const llarp::PubKey&
    PubKey() const override;
  };

  struct MockExitContext final : public llarp::exit::Context
  {
    bool allow_obtain{false};
    std::shared_ptr<llarp::handlers::ExitEndpoint> parent_holder;
    std::map<llarp::PathID_t, std::shared_ptr<MockExitEndpoint>> by_path;
    std::vector<std::shared_ptr<MockExitEndpoint>> created;

    explicit MockExitContext(llarp::AbstractRouter* r);

    bool
    ObtainNewExit(
        const llarp::PubKey& remote, const llarp::PathID_t& path, bool permit_internet) override;

    llarp::exit::Endpoint*
    FindEndpointForPath(const llarp::PathID_t& path) const override;
  };

  struct CascadeNode final : public llarp::test::TestRouter
  {
    std::string name;
    CascadeMesh& mesh;
    uint16_t listen_port{0};
    mocks::MockOutboundMessageHandler mock_omh;
    MockExitContext mock_exit;
    llarp::LinkMessageParser parser;
    std::map<llarp::RouterID, std::shared_ptr<mocks::MockLinkSession>> peer_sessions;
    std::set<llarp::RouterID> denied_path_targets;

    CascadeNode(
        std::string node_name,
        CascadeMesh& m,
        std::shared_ptr<llarp::test::FakeEventLoop> loop_ptr,
        bool is_snode,
        uint16_t port,
        bool allow_transit = true);

    ~CascadeNode() override;

    llarp::RouterID
    id() const;

    llarp::IOutboundMessageHandler&
    outboundMessageHandler() override;

    llarp::exit::Context&
    exitContext() override;

    bool
    PathToRouterAllowed(const llarp::RouterID& router) const override;

    mocks::MockLinkSession*
    SessionFor(const CascadeNode& peer);
  };

  struct CascadeBuilder final : public llarp::path::Builder,
                                public std::enable_shared_from_this<CascadeBuilder>
  {
    std::mutex events_mtx;
    std::vector<llarp::path::Path_ptr> built_paths;
    std::vector<llarp::path::Path_ptr> died_paths;
    std::vector<std::pair<llarp::path::Path_ptr, llarp::RouterID>> failed_hops;
    std::vector<std::pair<llarp::PathID_t, uint64_t>> data_discards;
    std::vector<llarp::service::ProtocolFrame> received_hs_frames;
    std::vector<std::tuple<std::vector<byte_t>, uint64_t, llarp::service::ProtocolType>>
        received_exit_packets;
    std::vector<std::shared_ptr<const llarp::dht::GotIntroMessage>> got_intros;
    std::vector<std::shared_ptr<const llarp::dht::GotRouterMessage>> got_routers;
    std::vector<std::shared_ptr<const llarp::dht::GotNameMessage>> got_names;
    size_t exit_updated_count{0};
    size_t exit_closed_count{0};

    CascadeBuilder(
        llarp::AbstractRouter* router, size_t num_paths, size_t hops, llarp::runtime::Actor& actor);

    bool
    ShouldBundleRC() const override;

    llarp::path::PathSet_ptr
    GetSelf() override;

    std::weak_ptr<llarp::path::PathSet>
    GetWeak() override;

    std::string
    Name() const override;

    void
    BlacklistSNode(const llarp::RouterID) override;

    void
    SendPacketToRemote(std::span<const byte_t>, llarp::service::ProtocolType) override;

    void
    HandlePathBuilt(llarp::path::Path_ptr path) override;

    void
    HandlePathDied(llarp::path::Path_ptr path) override;

    void
    HandlePathBuildFailedAt(llarp::path::Path_ptr path, llarp::RouterID hop) override;

    bool
    HandlePathDataDrop(
        llarp::path::Path_ptr path, const llarp::PathID_t& dst, uint64_t seq) override;

    llarp::runtime::Task<bool>
    HandlePathHiddenServiceFrame(
        llarp::path::Path_ptr path, llarp::service::ProtocolFrame&& frame) override;

    bool
    HandlePathHiddenServiceFrameFast(
        llarp::path::Path_ptr path, llarp::service::ProtocolFrame&& frame) override;

    bool
    HandlePathExitTraffic(
        llarp::path::Path_ptr path,
        std::span<const byte_t> pkt,
        uint64_t counter,
        llarp::service::ProtocolType t) override;

    bool
    HandlePathExitUpdated(llarp::path::Path_ptr path) override;

    bool
    HandlePathExitClosed(llarp::path::Path_ptr path) override;

    bool
    HandleGotIntroMessage(std::shared_ptr<const llarp::dht::GotIntroMessage> msg) override;

    bool
    HandleGotRouterMessage(std::shared_ptr<const llarp::dht::GotRouterMessage> msg) override;

    bool
    HandleGotNameMessage(std::shared_ptr<const llarp::dht::GotNameMessage> msg) override;
  };

  void
  ConnectBidirectional(CascadeNode& a, CascadeNode& b);

  struct FourHopCascade
  {
    std::shared_ptr<llarp::test::FakeEventLoop> loop;
    CascadeMesh mesh;
    std::unique_ptr<CascadeNode> client;
    std::array<std::unique_ptr<CascadeNode>, 4> relays;

    explicit FourHopCascade(
        uint16_t base_port = 1090, std::array<bool, 4> allow_transit = {true, true, true, true});

    std::vector<llarp::RouterContact>
    HopRCs() const;

    /// Builds one 4-hop path on `builder` and pumps until it is established (or returns nullptr).
    llarp::path::Path_ptr
    BuildAndEstablish(
        const std::shared_ptr<CascadeBuilder>& builder,
        CascadeNode& owner,
        llarp::path::PathRole roles = llarp::path::ePathRoleAny,
        llarp_time_t lifetime = llarp::path::default_lifetime);
  };
}  // namespace llarp::test::cascade
