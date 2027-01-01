#include <path/cascade_e2e_harness.hpp>

#include <llarp/constants/link_layer.hpp>
#include <llarp/constants/version.hpp>
#include <llarp/serialize.hpp>

#include <catch2/catch.hpp>

namespace llarp::test::cascade
{
  CascadeMesh::CascadeMesh(std::shared_ptr<llarp::test::FakeEventLoop> loop_ptr)
      : loop{std::move(loop_ptr)}
  {}

  void
  CascadeMesh::Enqueue(
      std::string from_name,
      llarp::RouterID from_id,
      llarp::RouterID to_id,
      const llarp::LinkMessageView& msg)
  {
    std::array<byte_t, MAX_LINK_MSG_SIZE> raw{};
    auto buf = std::span<byte_t>{raw};
    llarp::serialize::Encode(buf, msg);
    const auto encoded = llarp::span_consumed(std::span<byte_t>{raw}, buf);

    std::scoped_lock lock{mtx};
    auto it = by_id.find(to_id);
    std::string to_name = (it != by_id.end()) ? it->second->name : "unknown";
    WireTransfer xfer{
        .from_name = std::move(from_name),
        .to_name = std::move(to_name),
        .from_id = from_id,
        .to_id = to_id,
        .msg_name = msg.Name(),
        .wire_bytes = std::vector<byte_t>{encoded.begin(), encoded.end()}};
    transcript.push_back(xfer);
    pending.push_back(std::move(xfer));
  }

  std::vector<WireTransfer>
  CascadeMesh::TranscriptSnapshot()
  {
    std::scoped_lock lock{mtx};
    return transcript;
  }

  bool
  CascadeMesh::DeliverOne()
  {
    std::optional<WireTransfer> next;
    {
      std::scoped_lock lock{mtx};
      if (not pending.empty())
      {
        next = std::move(pending.front());
        pending.pop_front();
      }
    }
    if (not next)
      return false;

    if (on_deliver and not on_deliver(*next))
      return true;

    CascadeNode* src = nullptr;
    CascadeNode* dst = nullptr;
    {
      std::scoped_lock lock{mtx};
      if (auto it = by_id.find(next->from_id); it != by_id.end())
        src = it->second;
      if (auto it = by_id.find(next->to_id); it != by_id.end())
        dst = it->second;
    }
    REQUIRE(src != nullptr);
    REQUIRE(dst != nullptr);
    if (loop)
      loop->nowMs.fetch_add(5);
    auto* sess = dst->SessionFor(*src);
    const bool ok =
        llarp::test::run_on(dst->logicActor(), dst->parser.ProcessFrom(sess, next->wire_bytes));
    (void)ok;
    return true;
  }

  void
  CascadeMesh::PumpUntilIdle(
      std::chrono::milliseconds quiet_window, std::chrono::milliseconds timeout)
  {
    const auto deadline = std::chrono::steady_clock::now() + timeout;
    auto quiet_since = std::chrono::steady_clock::now();
    while (std::chrono::steady_clock::now() < deadline)
    {
      if (DeliverOne())
      {
        quiet_since = std::chrono::steady_clock::now();
        continue;
      }
      if (std::chrono::steady_clock::now() - quiet_since >= quiet_window)
        return;
      std::this_thread::sleep_for(2ms);
    }
  }

  MockExitEndpoint::MockExitEndpoint(
      const llarp::PubKey& remote_ident, llarp::handlers::ExitEndpoint* parent_holder)
      : llarp::exit::Endpoint{remote_ident, nullptr, false, llarp::net::ipv6addr_t{}, parent_holder}
      , remote_pk{remote_ident}
  {}

  void
  MockExitEndpoint::Close()
  {
    closed = true;
  }

  bool
  MockExitEndpoint::QueueOutboundTraffic(
      llarp::PathID_t txid,
      std::vector<byte_t> data,
      uint64_t counter,
      llarp::service::ProtocolType t)
  {
    outbound_packets.push_back(
        CapturedExitPacket{
            .txid = txid, .data = std::move(data), .counter = counter, .protocol = t});
    return true;
  }

  bool
  MockExitEndpoint::UpdateLocalPath(const llarp::PathID_t& next_path)
  {
    updated_paths.push_back(next_path);
    if (on_path_updated)
      on_path_updated(next_path, this);
    return true;
  }

  const llarp::PubKey&
  MockExitEndpoint::PubKey() const
  {
    return remote_pk;
  }

  MockExitContext::MockExitContext(llarp::AbstractRouter* r)
      : llarp::exit::Context{r}
      , parent_holder{std::make_shared<llarp::handlers::ExitEndpoint>("cascade-mock-exit", r)}
  {}

  bool
  MockExitContext::ObtainNewExit(
      const llarp::PubKey& remote, const llarp::PathID_t& path, bool /*permit_internet*/)
  {
    if (not allow_obtain)
      return false;
    auto ep = std::make_shared<MockExitEndpoint>(remote, parent_holder.get());
    ep->on_path_updated = [this](const llarp::PathID_t& next_path, MockExitEndpoint* raw) {
      for (const auto& candidate : created)
      {
        if (candidate.get() == raw)
        {
          by_path[next_path] = candidate;
          break;
        }
      }
    };
    by_path[path] = ep;
    created.push_back(ep);
    return true;
  }

  llarp::exit::Endpoint*
  MockExitContext::FindEndpointForPath(const llarp::PathID_t& path) const
  {
    if (auto it = by_path.find(path); it != by_path.end())
      return it->second.get();
    return nullptr;
  }

  CascadeNode::CascadeNode(
      std::string node_name,
      CascadeMesh& m,
      std::shared_ptr<llarp::test::FakeEventLoop> loop_ptr,
      bool is_snode,
      uint16_t port,
      bool allow_transit)
      : llarp::test::TestRouter{std::move(loop_ptr), is_snode}
      , name{std::move(node_name)}
      , mesh{m}
      , listen_port{port}
      , mock_exit{this}
      , parser{this}
  {
    if (is_snode)
    {
      llarp::AddressInfo ai;
      ai.pubkey = _rc.enckey;
      ai.ip = llarp::SockAddr{10, 0, 0, static_cast<uint8_t>(port & 0xffu), llarp::huint16_t{port}}
                  .getIPv6();
      ai.port = port;
      ai.dialect = "iwp";
      _rc.addrs.push_back(ai);
      _rc.routerVersion = llarp::RouterVersion{llarp::VERSION, llarp::constants::proto_version};
      REQUIRE(_rc.Sign(_identity));
      if (allow_transit)
        llarp::test::run_fn(logicActor(), [this]() { pathContext().AllowTransit(); });
      transitWorker().Start(1, 1);
    }

    onSend = [this](const llarp::RouterID& remote, const llarp::LinkMessageView& msg) {
      mesh.Enqueue(name, id(), remote, msg);
      return llarp::SendStatus::Success;
    };
    onQueue = [this](const llarp::RouterID& remote, const llarp::LinkMessageView& msg) {
      mesh.Enqueue(name, id(), remote, msg);
      return true;
    };
  }

  CascadeNode::~CascadeNode()
  {
    transitWorker().Stop();
    pathWorker().Stop();
  }

  llarp::RouterID
  CascadeNode::id() const
  {
    return llarp::RouterID{pubkey()};
  }

  llarp::IOutboundMessageHandler&
  CascadeNode::outboundMessageHandler()
  {
    return mock_omh;
  }

  llarp::exit::Context&
  CascadeNode::exitContext()
  {
    return mock_exit;
  }

  bool
  CascadeNode::PathToRouterAllowed(const llarp::RouterID& router) const
  {
    if (denied_path_targets.contains(router))
      return false;
    return llarp::test::TestRouter::PathToRouterAllowed(router);
  }

  mocks::MockLinkSession*
  CascadeNode::SessionFor(const CascadeNode& peer)
  {
    auto& sess = peer_sessions[peer.id()];
    if (not sess)
    {
      sess = std::make_shared<mocks::MockLinkSession>();
      sess->peer_pubkey = peer.pubkey();
      sess->remote_rc = peer.rc();
      sess->remote_endpoint = llarp::SockAddr{
          10, 0, 1, static_cast<uint8_t>(peer.listen_port & 0xffu), llarp::huint16_t{peer.listen_port}};
      sess->established = true;
      sess->ready = true;
      sess->inbound = true;
    }
    return sess.get();
  }

  CascadeBuilder::CascadeBuilder(
      llarp::AbstractRouter* router, size_t num_paths, size_t hops, llarp::runtime::Actor& actor)
      : llarp::path::Builder{router, num_paths, hops, actor}
  {}

  bool
  CascadeBuilder::ShouldBundleRC() const
  {
    return false;
  }

  llarp::path::PathSet_ptr
  CascadeBuilder::GetSelf()
  {
    return shared_from_this();
  }

  std::weak_ptr<llarp::path::PathSet>
  CascadeBuilder::GetWeak()
  {
    return weak_from_this();
  }

  std::string
  CascadeBuilder::Name() const
  {
    return "cascade-e2e-builder";
  }

  void
  CascadeBuilder::BlacklistSNode(const llarp::RouterID)
  {}

  void
  CascadeBuilder::SendPacketToRemote(std::span<const byte_t>, llarp::service::ProtocolType)
  {}

  void
  CascadeBuilder::HandlePathBuilt(llarp::path::Path_ptr path)
  {
    llarp::path::Builder::HandlePathBuilt(path);
    std::scoped_lock lock{events_mtx};
    built_paths.push_back(std::move(path));
  }

  void
  CascadeBuilder::HandlePathDied(llarp::path::Path_ptr path)
  {
    llarp::path::Builder::HandlePathDied(path);
    std::scoped_lock lock{events_mtx};
    died_paths.push_back(std::move(path));
  }

  void
  CascadeBuilder::HandlePathBuildFailedAt(llarp::path::Path_ptr path, llarp::RouterID hop)
  {
    llarp::path::Builder::HandlePathBuildFailedAt(path, hop);
    std::scoped_lock lock{events_mtx};
    failed_hops.emplace_back(std::move(path), hop);
  }

  bool
  CascadeBuilder::HandlePathDataDrop(
      llarp::path::Path_ptr /*path*/, const llarp::PathID_t& dst, uint64_t seq)
  {
    std::scoped_lock lock{events_mtx};
    data_discards.emplace_back(dst, seq);
    return true;
  }

  llarp::runtime::Task<bool>
  CascadeBuilder::HandlePathHiddenServiceFrame(
      llarp::path::Path_ptr path, llarp::service::ProtocolFrame&& frame)
  {
    co_return HandlePathHiddenServiceFrameFast(std::move(path), std::move(frame));
  }

  bool
  CascadeBuilder::HandlePathHiddenServiceFrameFast(
      llarp::path::Path_ptr /*path*/, llarp::service::ProtocolFrame&& frame)
  {
    std::scoped_lock lock{events_mtx};
    received_hs_frames.push_back(std::move(frame));
    return true;
  }

  bool
  CascadeBuilder::HandlePathExitTraffic(
      llarp::path::Path_ptr /*path*/,
      std::span<const byte_t> pkt,
      uint64_t counter,
      llarp::service::ProtocolType t)
  {
    std::scoped_lock lock{events_mtx};
    received_exit_packets.emplace_back(std::vector<byte_t>{pkt.begin(), pkt.end()}, counter, t);
    return true;
  }

  bool
  CascadeBuilder::HandlePathExitUpdated(llarp::path::Path_ptr /*path*/)
  {
    std::scoped_lock lock{events_mtx};
    ++exit_updated_count;
    return true;
  }

  bool
  CascadeBuilder::HandlePathExitClosed(llarp::path::Path_ptr /*path*/)
  {
    std::scoped_lock lock{events_mtx};
    ++exit_closed_count;
    return true;
  }

  bool
  CascadeBuilder::HandleGotIntroMessage(std::shared_ptr<const llarp::dht::GotIntroMessage> msg)
  {
    std::scoped_lock lock{events_mtx};
    got_intros.push_back(std::move(msg));
    return true;
  }

  bool
  CascadeBuilder::HandleGotRouterMessage(std::shared_ptr<const llarp::dht::GotRouterMessage> msg)
  {
    std::scoped_lock lock{events_mtx};
    got_routers.push_back(std::move(msg));
    return true;
  }

  bool
  CascadeBuilder::HandleGotNameMessage(std::shared_ptr<const llarp::dht::GotNameMessage> msg)
  {
    std::scoped_lock lock{events_mtx};
    got_names.push_back(std::move(msg));
    return true;
  }

  void
  ConnectBidirectional(CascadeNode& a, CascadeNode& b)
  {
    a.AddRC(b.rc());
    b.AddRC(a.rc());
    a.AddPeer(b.rc(), /*established=*/true, /*isOutbound=*/true);
    b.AddPeer(a.rc(), /*established=*/true, /*isOutbound=*/false);
  }

  FourHopCascade::FourHopCascade(uint16_t base_port, std::array<bool, 4> allow_transit)
      : loop{std::make_shared<llarp::test::FakeEventLoop>()}
      , mesh{loop}
      , client{std::make_unique<CascadeNode>("client", mesh, loop, false, base_port)}
  {
    for (size_t i = 0; i < 4; ++i)
    {
      relays[i] = std::make_unique<CascadeNode>(
          "R" + std::to_string(i + 1),
          mesh,
          loop,
          true,
          static_cast<uint16_t>(base_port + 1 + i),
          allow_transit[i]);
    }
    mesh.by_id[client->id()] = client.get();
    for (auto& r : relays)
      mesh.by_id[r->id()] = r.get();

    ConnectBidirectional(*client, *relays[0]);
    for (size_t i = 0; i < 3; ++i)
      ConnectBidirectional(*relays[i], *relays[i + 1]);
    for (auto& r : relays)
      client->AddRC(r->rc());
  }

  std::vector<llarp::RouterContact>
  FourHopCascade::HopRCs() const
  {
    std::vector<llarp::RouterContact> hop_rcs;
    hop_rcs.reserve(4);
    for (const auto& r : relays)
      hop_rcs.push_back(r->rc());
    return hop_rcs;
  }

  llarp::path::Path_ptr
  FourHopCascade::BuildAndEstablish(
      const std::shared_ptr<CascadeBuilder>& builder,
      CascadeNode& owner,
      llarp::path::PathRole roles,
      llarp_time_t lifetime)
  {
    auto hop_rcs = HopRCs();
    // Advance simulated time slightly and decay both client's BuildLimiter and R1's per-IP
    // PathContext limiter so consecutive builds from the same client are not rate-limited.
    loop->nowMs.fetch_add(2000);
    const auto now = loop->time_now();
    llarp::test::run_on(relays[0]->logicActor(), relays[0]->pathContext().ExpirePaths(now));
    auto path = llarp::test::run_fn(
        owner.logicActor(), [&owner, &builder, &hop_rcs, roles, lifetime, now]() {
          owner.pathBuildLimiter().Decay(now);
          return builder->StartBuild(hop_rcs, roles, lifetime);
        });
    if (not path)
      return nullptr;
    const bool ready = mesh.PumpUntil([&owner, &path]() {
      return llarp::test::run_fn(owner.logicActor(), [&path]() { return path->IsReady(); });
    });
    return ready ? path : nullptr;
  }
}  // namespace llarp::test::cascade
