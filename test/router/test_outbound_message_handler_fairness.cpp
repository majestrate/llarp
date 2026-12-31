#include <actor_test_util.hpp>
#include <llarp_test.hpp>
#include <test_router_harness.hpp>

#include <llarp/config/key_manager.hpp>
#include <llarp/link/server.hpp>
#include <llarp/link/session.hpp>
#include <llarp/messages/relay.hpp>
#include <llarp/net/ip_packet.hpp>
#include <llarp/router/outbound_message_handler.hpp>
#include <llarp/serialize.hpp>
#include <llarp/util/fairness_metrics.hpp>

#include <catch2/catch.hpp>

#include <atomic>
#include <chrono>
#include <coroutine>
#include <future>
#include <map>
#include <memory>
#include <mutex>
#include <thread>
#include <utility>
#include <vector>

using namespace std::chrono_literals;

namespace
{
  std::vector<byte_t>
  MakeIPv4TCPPacket(size_t tcpPayloadBytes, uint8_t tcpFlags, size_t tcpOptionsBytes = 0)
  {
    const size_t tcpHdrLen = 20U + tcpOptionsBytes;
    const size_t totalLen = 20U + tcpHdrLen + tcpPayloadBytes;
    std::vector<byte_t> pkt(totalLen, 0);
    pkt[0] = 0x45U;  // IPv4, IHL=5 (20 bytes)
    pkt[2] = static_cast<byte_t>((totalLen >> 8U) & 0xffU);
    pkt[3] = static_cast<byte_t>(totalLen & 0xffU);
    pkt[9] = static_cast<byte_t>(llarp::net::IPProtocol::TCP);
    pkt[20 + 12] = static_cast<byte_t>((tcpHdrLen / 4U) << 4U);
    pkt[20 + 13] = tcpFlags;
    return pkt;
  }

  std::vector<byte_t>
  MakeIPv6TCPPacket(size_t tcpPayloadBytes, uint8_t tcpFlags, size_t tcpOptionsBytes = 0)
  {
    const size_t tcpHdrLen = 20U + tcpOptionsBytes;
    const size_t payloadLen = tcpHdrLen + tcpPayloadBytes;
    std::vector<byte_t> pkt(40U + payloadLen, 0);
    pkt[0] = 0x60U;  // IPv6
    pkt[4] = static_cast<byte_t>((payloadLen >> 8U) & 0xffU);
    pkt[5] = static_cast<byte_t>(payloadLen & 0xffU);
    pkt[6] = static_cast<byte_t>(llarp::net::IPProtocol::TCP);
    pkt[40 + 12] = static_cast<byte_t>((tcpHdrLen / 4U) << 4U);
    pkt[40 + 13] = tcpFlags;
    return pkt;
  }

  struct FakeLinkEventHandler final : public llarp::ILinkEventHandler
  {
    llarp::RouterContact rc{};

    const llarp::RouterContact&
    GetOurRC() const override
    {
      return rc;
    }

    llarp::runtime::Task<bool>
    HandleLinkMessage(
        std::shared_ptr<llarp::ILinkSession>, std::span<const byte_t>) override
    {
      co_return true;
    }

    llarp::runtime::Task<bool>
    SignLinkBuffer(llarp::Signature&, std::span<const byte_t>) override
    {
      co_return true;
    }

    llarp::runtime::Task<void>
    OnSessionEstablished(std::shared_ptr<llarp::ILinkSession>, bool) override
    {
      co_return;
    }

    llarp::runtime::Task<void>
    OnSessionRenegotiate(llarp::RouterContact, llarp::RouterContact) override
    {
      co_return;
    }

    llarp::runtime::Task<void>
    OnConnectionTimedOut(std::shared_ptr<llarp::ILinkSession>) override
    {
      co_return;
    }

    llarp::runtime::Task<void>
    OnSessionClosed(llarp::RouterID) override
    {
      co_return;
    }

    void
    OnPumpDone() override
    {}
  };

  struct FakeLinkSession final : public llarp::ILinkSession
  {
    llarp::RouterContact remoteRC;
    llarp::SockAddr remoteAddr;
    llarp::ILinkLayer* linkLayer = nullptr;
    std::atomic<size_t> backlog{0};
    std::atomic<bool> backpressured{false};

    FakeLinkSession(llarp::RouterContact rc, llarp::ILinkLayer* parent)
        : remoteRC{std::move(rc)}, linkLayer{parent}
    {}

    llarp::runtime::Task<void>
    Pump() override
    {
      co_return;
    }

    llarp::runtime::Task<void>
    Tick(llarp_time_t) override
    {
      co_return;
    }

    llarp::runtime::Task<DeliveryStatus>
    SendMessageBuffer(Message_t, uint16_t) override
    {
      co_return DeliveryStatus::eDeliverySuccess;
    }

    llarp::runtime::Task<void>
    Start() override
    {
      co_return;
    }

    llarp::runtime::Task<void>
    Close() override
    {
      co_return;
    }

    llarp::runtime::Task<bool>
    SendKeepAlive() override
    {
      co_return true;
    }

    bool
    IsEstablished() const override
    {
      return true;
    }

    bool
    TimedOut(llarp_time_t) const override
    {
      return false;
    }

    llarp::PubKey
    GetPubKey() const override
    {
      return remoteRC.pubkey;
    }

    bool
    IsInbound() const override
    {
      return false;
    }

    const llarp::SockAddr&
    GetRemoteEndpoint() const override
    {
      return remoteAddr;
    }

    llarp::RouterContact
    GetRemoteRC() const override
    {
      return remoteRC;
    }

    size_t
    SendQueueBacklog() const override
    {
      return backlog.load(std::memory_order_seq_cst);
    }

    void
    MarkBackpressured() noexcept override
    {
      backpressured.store(true, std::memory_order_seq_cst);
    }

    void
    ClearBackpressured() noexcept override
    {
      backpressured.store(false, std::memory_order_seq_cst);
    }

    llarp::ILinkLayer*
    GetLinkLayer() const override
    {
      return linkLayer;
    }

    llarp::runtime::Task<bool>
    RenegotiateSession() override
    {
      co_return true;
    }

    bool
    ShouldPing() const override
    {
      return false;
    }

    llarp::SessionStats
    GetSessionStats() const override
    {
      return {};
    }

    llarp::runtime::Task<void>
    HandlePlaintext() override
    {
      co_return;
    }
  };

  struct RecordedSend
  {
    llarp::RouterID remote;
    llarp::PathID_t pathid;
    size_t encodedSize = 0;
    uint16_t priority = 0;
    uint64_t version = 0;
    byte_t tunnelFlags = 0;
  };

  struct FakeLinkLayer final : public llarp::ILinkLayer
  {
    std::mutex mutex;
    std::vector<RecordedSend> sent;
    std::shared_ptr<FakeLinkSession> trackedSession;
    std::atomic<bool> throwOnSend{false};
    std::atomic<bool> returnLeftoversOnce{false};

    FakeLinkLayer(
        std::shared_ptr<llarp::KeyManager> km,
        llarp::EventLoop_ptr loop,
        llarp::ILinkEventHandler& ev,
        llarp::runtime::Actor& worker)
        : llarp::ILinkLayer{std::move(km), std::move(loop), ev, worker}
    {}

    void
    StartActor()
    {
      actor().start("fake-link");
    }

    void
    StopActor()
    {
      actor().stop();
    }

    void
    RegisterSession(const llarp::RouterID& remote, const std::shared_ptr<llarp::ILinkSession>& sess)
    {
      m_AuthedLinks.emplace(remote, sess);
    }

    void
    EraseSession(const llarp::RouterID& remote)
    {
      m_AuthedLinks.erase(remote);
    }

    std::shared_ptr<llarp::ILinkSession>
    NewOutboundSession(const llarp::RouterContact&, const llarp::AddressInfo&) override
    {
      return nullptr;
    }

    llarp::runtime::Task<void>
    RunRecvLoop() override
    {
      co_return;
    }

    std::string_view
    Name() const override
    {
      return "fake";
    }

    uint16_t
    Rank() const override
    {
      return 0;
    }

    llarp::runtime::Task<std::vector<OutboundMessageItem>>
    SendBatchNoWait(llarp::RouterID remote, std::vector<OutboundMessageItem> batch) override
    {
      if (throwOnSend.load(std::memory_order_seq_cst))
        throw std::runtime_error{"simulated link send failure"};
      if (returnLeftoversOnce.exchange(false, std::memory_order_seq_cst))
        co_return std::move(batch);
      if (trackedSession)
        trackedSession->backlog.fetch_add(batch.size(), std::memory_order_seq_cst);
      std::scoped_lock lock{mutex};
      for (const auto& item : batch)
      {
        llarp::RelayUpstreamMessage decoded{};
        auto span = std::span<const byte_t>{item.message};
        llarp::PathID_t pid{};
        uint64_t ver = 0;
        byte_t flags = 0;
        try
        {
          llarp::serialize::Decode(span, decoded);
          pid = decoded.pathid;
          ver = decoded.version;
          flags = llarp::GetTunnelNonceFlags(decoded.Y);
        }
        catch (const std::exception&)
        {
          pid.Zero();
        }
        sent.push_back(RecordedSend{
            .remote = remote,
            .pathid = pid,
            .encodedSize = item.message.size(),
            .priority = item.priority,
            .version = ver,
            .tunnelFlags = flags});
      }
      co_return {};
    }

    std::vector<RecordedSend>
    SnapshotSent()
    {
      std::scoped_lock lock{mutex};
      return sent;
    }
  };

  llarp::RelayUpstreamMessage
  MakeRelayMsg(const llarp::PathID_t& pid, size_t payloadBytes, uint16_t priority = 0)
  {
    llarp::RelayUpstreamMessage msg{};
    msg.pathid = pid;
    msg.priority = priority;
    llarp::Randomize(msg.Y);
    std::vector<byte_t> payload(payloadBytes, byte_t{0x42});
    msg.X = std::span<const byte_t>{payload};
    return msg;
  }

  struct OMHTestFixture
  {
    llarp::test::TestRouter router;
    FakeLinkEventHandler events;
    llarp::runtime::Actor workerActor;
    std::shared_ptr<FakeLinkLayer> link;
    std::shared_ptr<FakeLinkSession> session;
    llarp::test::KeyedRC peer;
    llarp::OutboundMessageHandler omh;

    OMHTestFixture()
    {
      workerActor.start("fake-link-w");
      link = std::make_shared<FakeLinkLayer>(
          router.keyManager(), router.loop(), events, workerActor);
      link->StartActor();
      peer = llarp::test::MakeKeyedRC();
      router.AddRC(peer.rc);
      router.AddPeer(peer.rc);
      session = std::make_shared<FakeLinkSession>(peer.rc, link.get());
      link->trackedSession = session;
      link->RegisterSession(peer.id(), session);
      router.linkManager().AddLink(link, false);
      omh.Init(&router);
      omh.startActor();
    }

    ~OMHTestFixture()
    {
      omh.stopActor();
      link->StopActor();
      workerActor.stop();
    }

    void
    FlushOMH()
    {
      llarp::test::run_on(omh.actor(), omh.Pump());
      // Drain any dispatched SendBatchNoWait tasks on omh's actor.
      llarp::test::run_on(omh.actor(), []() -> llarp::runtime::Task<void> { co_return; }());
    }
  };
}  // namespace

TEST_CASE("net::IsSmallTCPControlPacket identifies pure TCP ACKs and rejects bulk data",
          "[net][fairness][ack]")
{
  constexpr uint8_t kACK = 0x10;
  constexpr uint8_t kSYN = 0x02;
  constexpr uint8_t kFIN = 0x01;
  constexpr uint8_t kRST = 0x04;

  REQUIRE(llarp::net::IsSmallTCPControlPacket(MakeIPv4TCPPacket(0, kACK)));
  REQUIRE(llarp::net::IsSmallTCPControlPacket(MakeIPv4TCPPacket(0, kACK, 12)));
  REQUIRE(llarp::net::IsSmallTCPControlPacket(MakeIPv4TCPPacket(0, kSYN)));
  REQUIRE(llarp::net::IsSmallTCPControlPacket(MakeIPv4TCPPacket(0, kFIN | kACK)));
  REQUIRE(llarp::net::IsSmallTCPControlPacket(MakeIPv4TCPPacket(0, kRST)));

  REQUIRE(llarp::net::IsSmallTCPControlPacket(MakeIPv6TCPPacket(0, kACK)));
  REQUIRE(llarp::net::IsSmallTCPControlPacket(MakeIPv6TCPPacket(0, kACK, 12)));

  // Reject any packet carrying TCP payload bytes (never reorder data).
  REQUIRE_FALSE(llarp::net::IsSmallTCPControlPacket(MakeIPv4TCPPacket(1, kACK)));
  REQUIRE_FALSE(llarp::net::IsSmallTCPControlPacket(MakeIPv4TCPPacket(1400, kACK)));
  REQUIRE_FALSE(llarp::net::IsSmallTCPControlPacket(MakeIPv6TCPPacket(4, kACK)));

  // Reject non-TCP, fragmented IPv4, zero-flag TCP, and truncated packets.
  auto udp = MakeIPv4TCPPacket(0, kACK);
  udp[9] = static_cast<byte_t>(llarp::net::IPProtocol::UDP);
  REQUIRE_FALSE(llarp::net::IsSmallTCPControlPacket(udp));

  auto frag = MakeIPv4TCPPacket(0, kACK);
  frag[6] = 0x20;  // MF flag
  REQUIRE_FALSE(llarp::net::IsSmallTCPControlPacket(frag));

  REQUIRE_FALSE(llarp::net::IsSmallTCPControlPacket(MakeIPv4TCPPacket(0, 0x00)));

  std::vector<byte_t> tiny(12, 0x45);
  REQUIRE_FALSE(llarp::net::IsSmallTCPControlPacket(tiny));

  // Boundary at MaxSmallTCPControlSize (128 bytes): 128B IPv4+TCP with options is accepted, 129B
  // is rejected.
  REQUIRE(llarp::net::IsSmallTCPControlPacket(MakeIPv4TCPPacket(0, kACK, 40)));
  // Exact 128B using IPv6 (40B) + TCP (20B) + options (40B) = 100B <= 128B, and 128B via payload=28B
  // rejected because payload > 0.
  REQUIRE_FALSE(llarp::net::IsSmallTCPControlPacket(MakeIPv6TCPPacket(28, kACK, 40)));
}

TEST_CASE_METHOD(
    llarp::test::LlarpTest<>,
    "OutboundMessageHandler achieves fair multi-path delivery and prioritizes return ACKs",
    "[router][fairness][ack]")
{
  OMHTestFixture fx;

  // Backpressure the peer while enqueueing 4 competing paths (60 messages each), then verify
  // fair round-robin service and backpressure stall metrics.
  fx.session->backlog.store(llarp::MAX_LINK_INFLIGHT_MESSAGES, std::memory_order_seq_cst);

  std::vector<llarp::PathID_t> paths(4);
  for (auto& pid : paths)
    llarp::Randomize(pid);

  for (const auto& pid : paths)
  {
    const auto msg = MakeRelayMsg(pid, 1200, 0);
    for (int i = 0; i < 40; ++i)
      REQUIRE(llarp::test::run_on(fx.omh.actor(), fx.omh.QueueMessageNoWait(fx.peer.id(), msg)));
  }

  fx.FlushOMH();
  REQUIRE(fx.link->SnapshotSent().empty());
  const auto stalledStats = fx.omh.GetQueueStats();
  REQUIRE(stalledStats.backpressureStalls >= 1);

  // Release 80 slots of capacity: 4 paths should receive ~20 messages each (JFI == 1.0).
  fx.session->backlog.store(llarp::MAX_LINK_INFLIGHT_MESSAGES - 80, std::memory_order_seq_cst);
  fx.FlushOMH();

  auto sentBatch = fx.link->SnapshotSent();
  REQUIRE(sentBatch.size() == 80);
  std::map<llarp::PathID_t, size_t> perPath;
  for (const auto& rec : sentBatch)
    ++perPath[rec.pathid];
  REQUIRE(perPath.size() == 4);
  std::vector<double> counts;
  for (const auto& pid : paths)
    counts.push_back(static_cast<double>(perPath[pid]));
  REQUIRE(llarp::util::JainsFairnessIndex(counts) >= 0.99);
  REQUIRE(llarp::util::MaxMinRatio(counts) <= 1.12);

  // Now test return ACK priority + dedicated ACK BQL headroom: while peer BQL is saturated above
  // even under-share bulk headroom (MAX_LINK_INFLIGHT_MESSAGES +
  // MAX_LINK_INFLIGHT_UNDERSHARE_HEADROOM), enqueue bulk data followed by ACK-priority frames and
  // confirm all 4 ACKs bypass the bulk BQL stall immediately while bulk remains queued.
  fx.session->backlog.store(
      llarp::MAX_LINK_INFLIGHT_MESSAGES + llarp::MAX_LINK_INFLIGHT_UNDERSHARE_HEADROOM,
      std::memory_order_seq_cst);
  const size_t beforeAckEnqueue = fx.link->SnapshotSent().size();
  llarp::PathID_t ackPath{};
  llarp::Randomize(ackPath);
  {
    const auto bulk = MakeRelayMsg(ackPath, 1400, 0);
    for (int i = 0; i < 10; ++i)
      REQUIRE(llarp::test::run_on(fx.omh.actor(), fx.omh.QueueMessageNoWait(fx.peer.id(), bulk)));
    const auto ack = MakeRelayMsg(ackPath, 256, llarp::RELAY_ACK_PRIORITY);
    for (int i = 0; i < 4; ++i)
      REQUIRE(llarp::test::run_on(fx.omh.actor(), fx.omh.QueueMessageNoWait(fx.peer.id(), ack)));
  }

  fx.FlushOMH();

  auto afterAck = fx.link->SnapshotSent();
  size_t ackPathDispatched = 0;
  size_t ackPriorityCount = 0;
  for (size_t i = beforeAckEnqueue; i < afterAck.size(); ++i)
  {
    if (afterAck[i].pathid == ackPath)
    {
      ++ackPathDispatched;
      if (afterAck[i].priority == llarp::RELAY_ACK_PRIORITY)
        ++ackPriorityCount;
    }
  }
  REQUIRE(ackPathDispatched == 4);
  REQUIRE(ackPriorityCount == 4);
}

TEST_CASE_METHOD(
    llarp::test::LlarpTest<>,
    "OutboundMessageHandler enforces byte-fair DRR across asymmetric frame sizes",
    "[router][fairness][drr]")
{
  OMHTestFixture fx;
  fx.session->backlog.store(llarp::MAX_LINK_INFLIGHT_MESSAGES, std::memory_order_seq_cst);

  llarp::PathID_t bigPath{};
  llarp::PathID_t smallPath{};
  llarp::Randomize(bigPath);
  llarp::Randomize(smallPath);

  const auto bigMsg = MakeRelayMsg(bigPath, 1400, 0);
  const auto smallMsg = MakeRelayMsg(smallPath, 350, 0);
  for (int i = 0; i < 60; ++i)
  {
    REQUIRE(llarp::test::run_on(fx.omh.actor(), fx.omh.QueueMessageNoWait(fx.peer.id(), bigMsg)));
    REQUIRE(llarp::test::run_on(fx.omh.actor(), fx.omh.QueueMessageNoWait(fx.peer.id(), smallMsg)));
  }

  // Release 50 message slots: under packet-RR, bigPath would transmit ~4x more bytes than
  // smallPath; under byte-fair DRR, byte share stays close to 1:1 (JFI >= 0.96).
  fx.session->backlog.store(llarp::MAX_LINK_INFLIGHT_MESSAGES - 50, std::memory_order_seq_cst);
  fx.FlushOMH();

  size_t bigBytes = 0;
  size_t smallBytes = 0;
  size_t smallMsgs = 0;
  size_t bigMsgs = 0;
  for (const auto& rec : fx.link->SnapshotSent())
  {
    if (rec.pathid == bigPath)
    {
      bigBytes += rec.encodedSize;
      ++bigMsgs;
    }
    else if (rec.pathid == smallPath)
    {
      smallBytes += rec.encodedSize;
      ++smallMsgs;
    }
  }

  REQUIRE(smallMsgs > bigMsgs * 2);
  const std::vector<double> byteShares = {
      static_cast<double>(bigBytes), static_cast<double>(smallBytes)};
  REQUIRE(llarp::util::JainsFairnessIndex(byteShares) >= 0.96);
  REQUIRE(llarp::util::MaxMinRatio(byteShares) <= 1.45);
}

TEST_CASE_METHOD(
    llarp::test::LlarpTest<>,
    "OutboundMessageHandler isolates under-share paths from peer BQL stalls and collateral CoDel",
    "[router][fairness][bql][codel]")
{
  OMHTestFixture fx;
  llarp::PathID_t heavyPath{};
  llarp::PathID_t lightPath{};
  llarp::Randomize(heavyPath);
  llarp::Randomize(lightPath);

  // Let heavyPath establish dominant load on the peer.
  const auto bulkHeavy = MakeRelayMsg(heavyPath, 1400, 0);
  for (int i = 0; i < 40; ++i)
    REQUIRE(
        llarp::test::run_on(fx.omh.actor(), fx.omh.QueueMessageNoWait(fx.peer.id(), bulkHeavy)));
  fx.FlushOMH();

  // Saturate the peer BQL at MAX_LINK_INFLIGHT_MESSAGES, then queue aged packets on both paths.
  fx.session->backlog.store(llarp::MAX_LINK_INFLIGHT_MESSAGES, std::memory_order_seq_cst);
  const size_t beforeContention = fx.link->SnapshotSent().size();
  const auto bulkLight = MakeRelayMsg(lightPath, 1400, 0);
  for (int i = 0; i < 10; ++i)
  {
    REQUIRE(
        llarp::test::run_on(fx.omh.actor(), fx.omh.QueueMessageNoWait(fx.peer.id(), bulkHeavy)));
    REQUIRE(
        llarp::test::run_on(fx.omh.actor(), fx.omh.QueueMessageNoWait(fx.peer.id(), bulkLight)));
  }

  // Wait past CoDel target + interval while peer BQL is saturated by heavyPath.
  std::this_thread::sleep_for(125ms);
  fx.FlushOMH();

  // lightPath (under-share) must make immediate forward progress via under-share BQL headroom
  // without suffering collateral CoDel drops, while heavyPath stays stalled at BQL.
  auto midSent = fx.link->SnapshotSent();
  size_t heavyMid = 0;
  size_t lightMid = 0;
  for (size_t i = beforeContention; i < midSent.size(); ++i)
  {
    if (midSent[i].pathid == heavyPath)
      ++heavyMid;
    else if (midSent[i].pathid == lightPath)
      ++lightMid;
  }
  REQUIRE(heavyMid == 0);
  REQUIRE(lightMid >= llarp::MIN_PATH_BQL_RESERVE);
  REQUIRE(fx.omh.GetQueueStats().codelDropped == 0);
}

TEST_CASE_METHOD(
    llarp::test::LlarpTest<>,
    "OutboundMessageHandler protects small ACK-sized frames from CoDel drops and splits drop stats",
    "[router][fairness][codel][ack]")
{
  OMHTestFixture fx;
  fx.session->backlog.store(llarp::MAX_LINK_INFLIGHT_MESSAGES, std::memory_order_seq_cst);

  // 1. Tail-drop counter increments when a path exceeds MAX_PATH_QUEUE_SIZE.
  llarp::PathID_t tailPath{};
  llarp::Randomize(tailPath);
  const auto bulkMsg = MakeRelayMsg(tailPath, 1400, 0);
  for (size_t i = 0; i < llarp::MAX_PATH_QUEUE_SIZE + 10; ++i)
    (void)llarp::test::run_on(fx.omh.actor(), fx.omh.QueueMessageNoWait(fx.peer.id(), bulkMsg));

  const auto tailStats = fx.omh.GetQueueStats();
  REQUIRE(tailStats.tailDropped == 10);
  REQUIRE(tailStats.codelDropped == 0);
  REQUIRE(tailStats.dropped == tailStats.tailDropped + tailStats.codelDropped);
  llarp::test::run_on(fx.omh.actor(), fx.omh.RemovePath(tailPath));

  // 2. Small ACK-sized priority-0 relay frames (<= SMALL_CONTROL_MESSAGE_BYTES) survive CoDel
  //    when tested as the sole active path on the peer.
  llarp::PathID_t smallPath{};
  llarp::Randomize(smallPath);
  const auto smallRelay = MakeRelayMsg(smallPath, 256, 0);
  constexpr size_t kCount = 12;
  for (size_t i = 0; i < kCount; ++i)
    REQUIRE(
        llarp::test::run_on(fx.omh.actor(), fx.omh.QueueMessageNoWait(fx.peer.id(), smallRelay)));

  std::this_thread::sleep_for(20ms);
  fx.session->backlog.store(llarp::MAX_LINK_INFLIGHT_MESSAGES - 1, std::memory_order_seq_cst);
  fx.FlushOMH();

  std::this_thread::sleep_for(115ms);
  fx.session->backlog.store(0, std::memory_order_seq_cst);
  fx.FlushOMH();

  // 3. Oversized bulk frames on their own path experience CoDel drops (at most 1 per turn).
  fx.session->backlog.store(llarp::MAX_LINK_INFLIGHT_MESSAGES, std::memory_order_seq_cst);
  llarp::PathID_t bulkPath{};
  llarp::Randomize(bulkPath);
  const auto largeRelay = MakeRelayMsg(bulkPath, 1400, 0);
  for (size_t i = 0; i < kCount; ++i)
    REQUIRE(
        llarp::test::run_on(fx.omh.actor(), fx.omh.QueueMessageNoWait(fx.peer.id(), largeRelay)));

  std::this_thread::sleep_for(20ms);
  fx.session->backlog.store(llarp::MAX_LINK_INFLIGHT_MESSAGES - 1, std::memory_order_seq_cst);
  fx.FlushOMH();

  std::this_thread::sleep_for(115ms);
  fx.session->backlog.store(0, std::memory_order_seq_cst);
  fx.FlushOMH();

  const auto sent = fx.link->SnapshotSent();
  size_t smallDelivered = 0;
  size_t largeDelivered = 0;
  for (const auto& rec : sent)
  {
    if (rec.pathid == smallPath)
    {
      REQUIRE(rec.encodedSize <= llarp::SMALL_CONTROL_MESSAGE_BYTES);
      ++smallDelivered;
    }
    else if (rec.pathid == bulkPath)
    {
      REQUIRE(rec.encodedSize > llarp::SMALL_CONTROL_MESSAGE_BYTES);
      ++largeDelivered;
    }
  }

  const auto stats = fx.omh.GetQueueStats();
  REQUIRE(smallDelivered == kCount);
  REQUIRE(stats.smallPacketProtected >= 1);
  REQUIRE(stats.codelDropped >= 1);
  REQUIRE(largeDelivered < kCount);
  REQUIRE(stats.dropped == stats.tailDropped + stats.codelDropped);
}

TEST_CASE_METHOD(
    llarp::test::LlarpTest<>,
    "OutboundMessageHandler preserves hysteresis above LINK_BACKPRESSURE_LOW_WATER for over-share",
    "[router][fairness][bql]")
{
  STATIC_REQUIRE(llarp::MAX_LINK_INFLIGHT_OVERSHARE > llarp::LINK_BACKPRESSURE_LOW_WATER);
  STATIC_REQUIRE(llarp::MAX_LINK_INFLIGHT_OVERSHARE < llarp::MAX_LINK_INFLIGHT_MESSAGES);

  OMHTestFixture fx;
  llarp::PathID_t heavyPath{};
  llarp::PathID_t lightPath{};
  llarp::Randomize(heavyPath);
  llarp::Randomize(lightPath);

  const auto bulkHeavy = MakeRelayMsg(heavyPath, 1400, 0);
  const auto bulkLight = MakeRelayMsg(lightPath, 1400, 0);
  for (int i = 0; i < 40; ++i)
    REQUIRE(
        llarp::test::run_on(fx.omh.actor(), fx.omh.QueueMessageNoWait(fx.peer.id(), bulkHeavy)));
  fx.FlushOMH();

  // At LINK_BACKPRESSURE_LOW_WATER under active two-path contention, an over-share path still
  // has hysteresis headroom up to MAX_LINK_INFLIGHT_OVERSHARE (so it sends a multi-packet batch
  // rather than ping-ponging 1 packet at a time), then stalls while the under-share path runs.
  fx.session->backlog.store(llarp::LINK_BACKPRESSURE_LOW_WATER, std::memory_order_seq_cst);
  const size_t beforeLowWater = fx.link->SnapshotSent().size();
  for (int i = 0; i < 30; ++i)
  {
    REQUIRE(
        llarp::test::run_on(fx.omh.actor(), fx.omh.QueueMessageNoWait(fx.peer.id(), bulkHeavy)));
    REQUIRE(
        llarp::test::run_on(fx.omh.actor(), fx.omh.QueueMessageNoWait(fx.peer.id(), bulkLight)));
  }
  fx.FlushOMH();

  const auto afterLowWater = fx.link->SnapshotSent();
  size_t heavySentAtLowWater = 0;
  size_t lightSentAtLowWater = 0;
  for (size_t i = beforeLowWater; i < afterLowWater.size(); ++i)
  {
    if (afterLowWater[i].pathid == heavyPath)
      ++heavySentAtLowWater;
    else if (afterLowWater[i].pathid == lightPath)
      ++lightSentAtLowWater;
  }
  REQUIRE(heavySentAtLowWater >= 4);
  REQUIRE(heavySentAtLowWater < 30);
  REQUIRE(lightSentAtLowWater > heavySentAtLowWater);

  // Once backlog reaches MAX_LINK_INFLIGHT_OVERSHARE under active contention, over-share stalls
  // immediately while under-share continues making forward progress.
  OMHTestFixture fxCap;
  const auto bulkHeavyCap = MakeRelayMsg(heavyPath, 1400, 0);
  const auto bulkLightCap = MakeRelayMsg(lightPath, 1400, 0);
  for (int i = 0; i < 40; ++i)
    REQUIRE(llarp::test::run_on(
        fxCap.omh.actor(), fxCap.omh.QueueMessageNoWait(fxCap.peer.id(), bulkHeavyCap)));
  fxCap.FlushOMH();

  // Hold both queues back while enqueueing so both paths contend simultaneously on the flush.
  fxCap.session->backlog.store(
      llarp::MAX_LINK_INFLIGHT_MESSAGES + llarp::MAX_LINK_INFLIGHT_UNDERSHARE_HEADROOM,
      std::memory_order_seq_cst);
  const size_t beforeOverShareCap = fxCap.link->SnapshotSent().size();
  for (int i = 0; i < 25; ++i)
  {
    REQUIRE(llarp::test::run_on(
        fxCap.omh.actor(), fxCap.omh.QueueMessageNoWait(fxCap.peer.id(), bulkHeavyCap)));
    REQUIRE(llarp::test::run_on(
        fxCap.omh.actor(), fxCap.omh.QueueMessageNoWait(fxCap.peer.id(), bulkLightCap)));
  }
  fxCap.session->backlog.store(llarp::MAX_LINK_INFLIGHT_OVERSHARE, std::memory_order_seq_cst);
  fxCap.FlushOMH();

  const auto afterOverShareCap = fxCap.link->SnapshotSent();
  size_t heavyAtCap = 0;
  size_t lightAtCap = 0;
  for (size_t i = beforeOverShareCap; i < afterOverShareCap.size(); ++i)
  {
    if (afterOverShareCap[i].pathid == heavyPath)
      ++heavyAtCap;
    else if (afterOverShareCap[i].pathid == lightPath)
      ++lightAtCap;
  }
  REQUIRE(heavyAtCap == 0);
  REQUIRE(lightAtCap >= 16);
}

TEST_CASE_METHOD(
    llarp::test::LlarpTest<>,
    "OutboundMessageHandler isolates distinct flow_key queues sharing one PathID and cleans up on "
    "RemovePath",
    "[router][fairness][flowkey]")
{
  OMHTestFixture fx;
  llarp::PathID_t sharedPath{};
  llarp::Randomize(sharedPath);

  auto heavyFlow = MakeRelayMsg(sharedPath, 1400, 0);
  heavyFlow.flow_key = 101;
  auto lightFlow = MakeRelayMsg(sharedPath, 1400, 0);
  lightFlow.flow_key = 202;

  // Establish dominant load on heavyFlow while sharing sharedPath.
  for (int i = 0; i < 40; ++i)
    REQUIRE(
        llarp::test::run_on(fx.omh.actor(), fx.omh.QueueMessageNoWait(fx.peer.id(), heavyFlow)));
  fx.FlushOMH();

  // At MAX_LINK_INFLIGHT_MESSAGES, heavyFlow must stall while lightFlow on the SAME PathID_t
  // gets under-share headroom because it has its own (PathID, flow_key) queue.
  fx.session->backlog.store(llarp::MAX_LINK_INFLIGHT_MESSAGES, std::memory_order_seq_cst);
  const size_t beforeContention = fx.link->SnapshotSent().size();
  for (int i = 0; i < 10; ++i)
    REQUIRE(
        llarp::test::run_on(fx.omh.actor(), fx.omh.QueueMessageNoWait(fx.peer.id(), heavyFlow)));
  for (int i = 0; i < 6; ++i)
    REQUIRE(
        llarp::test::run_on(fx.omh.actor(), fx.omh.QueueMessageNoWait(fx.peer.id(), lightFlow)));
  fx.FlushOMH();

  const auto afterContention = fx.link->SnapshotSent();
  const size_t sentDuringContention = afterContention.size() - beforeContention;
  REQUIRE(sentDuringContention >= llarp::MIN_PATH_BQL_RESERVE);
  REQUIRE(sentDuringContention <= 6);

  // Removing sharedPath must purge all queued messages across every flow_key on that path.
  llarp::test::run_on(fx.omh.actor(), fx.omh.RemovePath(sharedPath));
  fx.session->backlog.store(0, std::memory_order_seq_cst);
  const size_t afterRemove = fx.link->SnapshotSent().size();
  fx.FlushOMH();
  REQUIRE(fx.link->SnapshotSent().size() == afterRemove);
}

TEST_CASE_METHOD(
    llarp::test::LlarpTest<>,
    "OutboundMessageHandler marks v1 relay frames with 1-bit MSB CE via mixer, coalesces CE "
    "bursts, and drops v0 or ceiling-exceeding frames",
    "[router][fairness][codel][ecn]")
{
  OMHTestFixture fx;
  constexpr size_t kCount = 12;

  // 1. v1 unmarked frames (0x00) are marked CE (0x80) via CoDel + TunnelCEMixer without dropping
  //    when CoDel triggers below CODEL_ECN_DROP_CEILING, keeping reserved bits [6:0] zeroed.
  fx.session->backlog.store(llarp::MAX_LINK_INFLIGHT_MESSAGES, std::memory_order_seq_cst);
  llarp::PathID_t ecnPath{};
  llarp::Randomize(ecnPath);
  auto ecnMsg = MakeRelayMsg(ecnPath, 1400, 0);
  ecnMsg.version = llarp::RELAY_VERSION_ECN;
  llarp::SetTunnelNonceFlags(ecnMsg.Y, llarp::ClearTunnelECNCE());
  REQUIRE(llarp::GetTunnelNonceFlags(ecnMsg.Y) == byte_t{0x00U});
  for (size_t i = 0; i < kCount; ++i)
    REQUIRE(llarp::test::run_on(fx.omh.actor(), fx.omh.QueueMessageNoWait(fx.peer.id(), ecnMsg)));

  std::this_thread::sleep_for(20ms);
  fx.session->backlog.store(llarp::MAX_LINK_INFLIGHT_MESSAGES - 1, std::memory_order_seq_cst);
  fx.FlushOMH();

  std::this_thread::sleep_for(115ms);
  fx.session->backlog.store(0, std::memory_order_seq_cst);
  fx.FlushOMH();

  const auto ecnStats = fx.omh.GetQueueStats();
  REQUIRE(ecnStats.codelEcnMarked >= 1);
  REQUIRE(ecnStats.codelDropped == 0);

  size_t ecnDelivered = 0;
  size_t ceMarked = 0;
  for (const auto& rec : fx.link->SnapshotSent())
  {
    if (rec.pathid == ecnPath)
    {
      ++ecnDelivered;
      CHECK(rec.version == llarp::RELAY_VERSION_ECN);
      CHECK((rec.tunnelFlags & llarp::TUNNEL_FLAGS_MASK) == byte_t{0x00U});
      if (llarp::IsTunnelECNMarked(rec.tunnelFlags))
      {
        CHECK(rec.tunnelFlags == byte_t{0x80U});
        ++ceMarked;
      }
      else
      {
        CHECK(rec.tunnelFlags == byte_t{0x00U});
      }
    }
  }
  REQUIRE(ecnDelivered == kCount);
  REQUIRE(ceMarked == 1);

  // 2. An incoming burst of v1 CE=1 frames (even with corrupted lower bits) is scrubbed and
  //    coalesced to strictly one CE=1 frame within a single cooldown window.
  llarp::PathID_t burstPath{};
  llarp::Randomize(burstPath);
  auto burstMsg = MakeRelayMsg(burstPath, 1400, 0);
  burstMsg.version = llarp::RELAY_VERSION_ECN;
  burstMsg.Y[llarp::TUNNEL_NONCE_FLAGS_INDEX] = byte_t{0x81U};  // CE=1, dirty lower bits
  for (size_t i = 0; i < kCount; ++i)
    REQUIRE(llarp::test::run_on(fx.omh.actor(), fx.omh.QueueMessageNoWait(fx.peer.id(), burstMsg)));
  fx.FlushOMH();

  size_t burstDelivered = 0;
  size_t burstCE = 0;
  for (const auto& rec : fx.link->SnapshotSent())
  {
    if (rec.pathid == burstPath)
    {
      ++burstDelivered;
      CHECK((rec.tunnelFlags & llarp::TUNNEL_FLAGS_MASK) == byte_t{0x00U});
      if (llarp::IsTunnelECNMarked(rec.tunnelFlags))
      {
        CHECK(rec.tunnelFlags == byte_t{0x80U});
        ++burstCE;
      }
      else
      {
        CHECK(rec.tunnelFlags == byte_t{0x00U});
      }
    }
  }
  REQUIRE(burstDelivered == kCount);
  REQUIRE(burstCE == 1);

  // 3. Legacy v0 frames are still hard-dropped by CoDel (never ECN-marked).
  fx.session->backlog.store(llarp::MAX_LINK_INFLIGHT_MESSAGES, std::memory_order_seq_cst);
  llarp::PathID_t v0Path{};
  llarp::Randomize(v0Path);
  auto v0Msg = MakeRelayMsg(v0Path, 1400, 0);
  v0Msg.version = llarp::RELAY_VERSION_LEGACY;
  for (size_t i = 0; i < kCount; ++i)
    REQUIRE(llarp::test::run_on(fx.omh.actor(), fx.omh.QueueMessageNoWait(fx.peer.id(), v0Msg)));

  std::this_thread::sleep_for(20ms);
  fx.session->backlog.store(llarp::MAX_LINK_INFLIGHT_MESSAGES - 1, std::memory_order_seq_cst);
  fx.FlushOMH();

  std::this_thread::sleep_for(115ms);
  fx.session->backlog.store(0, std::memory_order_seq_cst);
  fx.FlushOMH();

  const auto v0Stats = fx.omh.GetQueueStats();
  REQUIRE(v0Stats.codelEcnMarked == ecnStats.codelEcnMarked);
  REQUIRE(v0Stats.codelDropped >= 1);

  // 4. v1 frames exceeding CODEL_ECN_DROP_CEILING are hard-dropped.
  fx.session->backlog.store(llarp::MAX_LINK_INFLIGHT_MESSAGES, std::memory_order_seq_cst);
  llarp::PathID_t ceilingPath{};
  llarp::Randomize(ceilingPath);
  auto ceilingMsg = MakeRelayMsg(ceilingPath, 1400, 0);
  ceilingMsg.version = llarp::RELAY_VERSION_ECN;
  llarp::SetTunnelNonceFlags(ceilingMsg.Y, llarp::ClearTunnelECNCE());
  for (size_t i = 0; i < kCount; ++i)
    REQUIRE(
        llarp::test::run_on(fx.omh.actor(), fx.omh.QueueMessageNoWait(fx.peer.id(), ceilingMsg)));

  std::this_thread::sleep_for(20ms);
  fx.session->backlog.store(llarp::MAX_LINK_INFLIGHT_MESSAGES - 1, std::memory_order_seq_cst);
  fx.FlushOMH();

  std::this_thread::sleep_for(llarp::CODEL_ECN_DROP_CEILING + 20ms);
  fx.session->backlog.store(0, std::memory_order_seq_cst);
  fx.FlushOMH();

  const auto ceilingStats = fx.omh.GetQueueStats();
  REQUIRE(ceilingStats.codelEcnMarked == v0Stats.codelEcnMarked);
  REQUIRE(ceilingStats.codelDropped > v0Stats.codelDropped);
}

TEST_CASE_METHOD(
    llarp::test::LlarpTest<>,
    "OutboundMessageHandler flow-layer edge cases: control bypass, DRR jumbo, reservation "
    "release, late RemovePath, and small CE deferral",
    "[router][fairness][edge]")
{
  SECTION("Control (zero pathid) and priority > RELAY_ACK_PRIORITY bypass saturated peer BQL")
  {
    OMHTestFixture fx;
    fx.session->backlog.store(
        llarp::MAX_LINK_INFLIGHT_MESSAGES + llarp::MAX_LINK_INFLIGHT_ACK_HEADROOM + 32,
        std::memory_order_seq_cst);

    llarp::PathID_t zeroPath{};
    zeroPath.Zero();
    auto ctrlMsg = MakeRelayMsg(zeroPath, 256, 0);
    ctrlMsg.flow_key = 999;  // Must collapse to zeroKey and still bypass BQL.
    REQUIRE(llarp::test::run_on(fx.omh.actor(), fx.omh.QueueMessageNoWait(fx.peer.id(), ctrlMsg)));

    llarp::PathID_t dataPath{};
    llarp::Randomize(dataPath);
    const auto hiPrio = MakeRelayMsg(dataPath, 256, llarp::RELAY_ACK_PRIORITY + 4);
    const auto bulk = MakeRelayMsg(dataPath, 1400, 0);
    REQUIRE(llarp::test::run_on(fx.omh.actor(), fx.omh.QueueMessageNoWait(fx.peer.id(), bulk)));
    REQUIRE(llarp::test::run_on(fx.omh.actor(), fx.omh.QueueMessageNoWait(fx.peer.id(), hiPrio)));

    fx.FlushOMH();

    const auto sent = fx.link->SnapshotSent();
    REQUIRE(sent.size() == 2);
    CHECK(sent[0].pathid.IsZero());
    CHECK(sent[1].pathid == dataPath);
    CHECK(sent[1].priority == llarp::RELAY_ACK_PRIORITY + 4);
  }

  SECTION("DRR sends an oversized frame larger than DRR_QUANTUM_BYTES without starvation")
  {
    OMHTestFixture fx;
    llarp::PathID_t jumboPath{};
    llarp::Randomize(jumboPath);
    // Encoded size exceeds DRR_QUANTUM_BYTES (2048).
    const auto jumbo = MakeRelayMsg(jumboPath, 4096, 0);
    REQUIRE(llarp::test::run_on(fx.omh.actor(), fx.omh.QueueMessageNoWait(fx.peer.id(), jumbo)));
    fx.FlushOMH();

    const auto sent = fx.link->SnapshotSent();
    REQUIRE(sent.size() == 1);
    CHECK(sent[0].pathid == jumboPath);
    CHECK(sent[0].encodedSize > llarp::DRR_QUANTUM_BYTES);
  }

  SECTION("SendBatchNoWait exception releases reservation and does not stall subsequent pumps")
  {
    OMHTestFixture fx;
    llarp::PathID_t path{};
    llarp::Randomize(path);
    const auto msg = MakeRelayMsg(path, 1400, 0);

    fx.link->throwOnSend.store(true, std::memory_order_seq_cst);
    REQUIRE(llarp::test::run_on(fx.omh.actor(), fx.omh.QueueMessageNoWait(fx.peer.id(), msg)));
    fx.FlushOMH();
    REQUIRE(fx.link->SnapshotSent().empty());

    // Recover link; reservation must have been released so the next message sends cleanly.
    fx.link->throwOnSend.store(false, std::memory_order_seq_cst);
    REQUIRE(llarp::test::run_on(fx.omh.actor(), fx.omh.QueueMessageNoWait(fx.peer.id(), msg)));
    fx.FlushOMH();
    REQUIRE(fx.link->SnapshotSent().size() == 1);
  }

  SECTION("RemovePath rejects late arrivals and resolves pending waiters with NoLink")
  {
    OMHTestFixture fx;
    llarp::PathID_t deadPath{};
    llarp::Randomize(deadPath);

    fx.session->backlog.store(llarp::MAX_LINK_INFLIGHT_MESSAGES, std::memory_order_seq_cst);
    const auto msg = MakeRelayMsg(deadPath, 1400, 0);
    REQUIRE(llarp::test::run_on(fx.omh.actor(), fx.omh.QueueMessageNoWait(fx.peer.id(), msg)));
    fx.FlushOMH();

    llarp::test::run_on(fx.omh.actor(), fx.omh.RemovePath(deadPath));

    // Late no-wait arrival on the recently removed path must be silently rejected.
    REQUIRE_FALSE(
        llarp::test::run_on(fx.omh.actor(), fx.omh.QueueMessageNoWait(fx.peer.id(), msg)));

    fx.session->backlog.store(0, std::memory_order_seq_cst);
    fx.FlushOMH();
    REQUIRE(fx.link->SnapshotSent().empty());
  }

  SECTION("Small v1 frame with CE=1 strips CE from itself and defers onto next bulk v1 frame")
  {
    OMHTestFixture fx;
    llarp::PathID_t ecnPath{};
    llarp::Randomize(ecnPath);

    auto smallCE = MakeRelayMsg(ecnPath, 200, 0);
    smallCE.version = llarp::RELAY_VERSION_ECN;
    llarp::SetTunnelNonceFlags(smallCE.Y, llarp::MarkTunnelECNCE());

    auto bulkUnmarked = MakeRelayMsg(ecnPath, 1400, 0);
    bulkUnmarked.version = llarp::RELAY_VERSION_ECN;
    llarp::SetTunnelNonceFlags(bulkUnmarked.Y, llarp::ClearTunnelECNCE());

    REQUIRE(llarp::test::run_on(fx.omh.actor(), fx.omh.QueueMessageNoWait(fx.peer.id(), smallCE)));
    // Enqueue enough bulk frames to cover maxDeferPackets (3) + 1 regardless of RNG roll.
    constexpr size_t kBulkCount = 4;
    for (size_t i = 0; i < kBulkCount; ++i)
      REQUIRE(llarp::test::run_on(
          fx.omh.actor(), fx.omh.QueueMessageNoWait(fx.peer.id(), bulkUnmarked)));
    fx.FlushOMH();

    const auto sent = fx.link->SnapshotSent();
    REQUIRE(sent.size() == 1 + kBulkCount);
    CHECK(sent[0].encodedSize <= llarp::SMALL_CONTROL_MESSAGE_BYTES);
    CHECK(sent[0].tunnelFlags == byte_t{0x00U});
    size_t bulkCEMarks = 0;
    for (size_t i = 1; i < sent.size(); ++i)
    {
      CHECK(sent[i].encodedSize > llarp::SMALL_CONTROL_MESSAGE_BYTES);
      if (sent[i].tunnelFlags == byte_t{0x80U})
        ++bulkCEMarks;
      else
        CHECK(sent[i].tunnelFlags == byte_t{0x00U});
    }
    CHECK(bulkCEMarks == 1);
  }

  SECTION("Expired session cache triggers async refresh without dropping queued packets")
  {
    OMHTestFixture fx;
    llarp::PathID_t path{};
    llarp::Randomize(path);
    const auto msg = MakeRelayMsg(path, 1400, 0);

    // Populate session cache once, then invalidate and replace session with a live one.
    REQUIRE(llarp::test::run_on(fx.omh.actor(), fx.omh.QueueMessageNoWait(fx.peer.id(), msg)));
    fx.FlushOMH();
    REQUIRE(fx.link->SnapshotSent().size() == 1);

    fx.omh.InvalidateSessionCache(fx.peer.id());
    fx.FlushOMH();
    REQUIRE(llarp::test::run_on(fx.omh.actor(), fx.omh.QueueMessageNoWait(fx.peer.id(), msg)));
    fx.FlushOMH();
    REQUIRE(fx.link->SnapshotSent().size() == 2);
  }

  SECTION("CoDel v1 ECN marking is capped by MaxCoDelDropsPerTurn even when m_DropNext lags")
  {
    OMHTestFixture fx;
    constexpr size_t kCount = 12;
    fx.session->backlog.store(llarp::MAX_LINK_INFLIGHT_MESSAGES, std::memory_order_seq_cst);
    llarp::PathID_t ecnPath{};
    llarp::Randomize(ecnPath);
    auto ecnMsg = MakeRelayMsg(ecnPath, 1400, 0);
    ecnMsg.version = llarp::RELAY_VERSION_ECN;
    llarp::SetTunnelNonceFlags(ecnMsg.Y, llarp::ClearTunnelECNCE());
    for (size_t i = 0; i < kCount; ++i)
      REQUIRE(llarp::test::run_on(fx.omh.actor(), fx.omh.QueueMessageNoWait(fx.peer.id(), ecnMsg)));

    // Arm CoDel above target.
    std::this_thread::sleep_for(20ms);
    fx.session->backlog.store(llarp::MAX_LINK_INFLIGHT_MESSAGES - 1, std::memory_order_seq_cst);
    fx.FlushOMH();

    // Sleep past interval (100ms) while staying below CODEL_ECN_DROP_CEILING (250ms), then flush
    // the entire remaining queue in a single turn.
    std::this_thread::sleep_for(180ms);
    fx.session->backlog.store(0, std::memory_order_seq_cst);
    fx.FlushOMH();

    const auto stats = fx.omh.GetQueueStats();
    REQUIRE(stats.codelDropped == 0);
    REQUIRE(stats.codelEcnMarked == 1);
  }

  SECTION("SendBatchNoWait leftover fallback invalidates session cache and delivers via manager")
  {
    OMHTestFixture fx;
    llarp::PathID_t path{};
    llarp::Randomize(path);
    const auto msg = MakeRelayMsg(path, 1400, 0);

    // Return leftovers once from the cached link: OMH must invalidate cache and retry via
    // linkManager().SendBatchNoWait(), which hops through the link actor to deliver on retry.
    fx.link->returnLeftoversOnce.store(true, std::memory_order_seq_cst);
    REQUIRE(llarp::test::run_on(fx.omh.actor(), fx.omh.QueueMessageNoWait(fx.peer.id(), msg)));
    fx.FlushOMH();
    const auto deadline = std::chrono::steady_clock::now() + 2s;
    while (fx.link->SnapshotSent().empty() and std::chrono::steady_clock::now() < deadline)
      std::this_thread::sleep_for(1ms);
    REQUIRE(fx.link->SnapshotSent().size() == 1);
  }

  SECTION("Dekker backpressure marks session backpressured when peer BQL is saturated")
  {
    OMHTestFixture fx;
    fx.session->backlog.store(llarp::MAX_LINK_INFLIGHT_MESSAGES, std::memory_order_seq_cst);
    llarp::PathID_t path{};
    llarp::Randomize(path);
    const auto msg = MakeRelayMsg(path, 1400, 0);
    REQUIRE(llarp::test::run_on(fx.omh.actor(), fx.omh.QueueMessageNoWait(fx.peer.id(), msg)));
    fx.FlushOMH();

    CHECK(fx.session->backpressured.load(std::memory_order_seq_cst));
    CHECK(fx.omh.GetQueueStats().backpressureStalls >= 1);
  }

  SECTION("Vanished session backs off RefreshSessionCache instead of spinning Pump")
  {
    OMHTestFixture fx;
    llarp::PathID_t path{};
    llarp::Randomize(path);
    const auto msg = MakeRelayMsg(path, 1400, 0);

    // Queue a message while session is valid but saturated so it sits in outboundMessageQueues.
    fx.session->backlog.store(llarp::MAX_LINK_INFLIGHT_MESSAGES, std::memory_order_seq_cst);
    REQUIRE(llarp::test::run_on(fx.omh.actor(), fx.omh.QueueMessageNoWait(fx.peer.id(), msg)));
    fx.FlushOMH();

    // Remove the session from link layer and invalidate cache so LookupSession returns nullptr.
    fx.omh.InvalidateSessionCache(fx.peer.id());
    fx.link->EraseSession(fx.peer.id());
    fx.FlushOMH();
    const auto ticksAfterDrop = fx.omh.GetQueueStats().numTicks;

    // Wait briefly and confirm RefreshSessionCache did NOT trigger a runaway Pump spin loop.
    std::this_thread::sleep_for(30ms);
    fx.FlushOMH();
    const auto ticksLater = fx.omh.GetQueueStats().numTicks;
    CHECK(ticksLater - ticksAfterDrop <= 2);
  }

  SECTION("stopActor cleans up queued waitable messages without hanging")
  {
    OMHTestFixture fx;
    llarp::OutboundMessageHandler smallOmh{3};
    smallOmh.Init(&fx.router);
    smallOmh.startActor();

    llarp::PathID_t path{};
    llarp::Randomize(path);
    const auto msg = MakeRelayMsg(path, 512, 0);

    // Enqueue waitable messages through the real actor path and confirm stopActor exits cleanly.
    const auto st =
        llarp::test::run_on(smallOmh.actor(), smallOmh.QueueMessage(fx.peer.id(), msg));
    CHECK((st == llarp::SendStatus::Success or st == llarp::SendStatus::NoLink
           or st == llarp::SendStatus::Congestion));
    smallOmh.stopActor();
  }
}

namespace
{
  struct FakePendingSessionMaker final : public llarp::IOutboundSessionMaker
  {
    std::mutex mutex;
    std::atomic<size_t> createCalls{0};
    struct PendingWaiter
    {
      llarp::RouterID router;
      llarp::SessionResult result{llarp::SessionResult::Timeout};
      std::coroutine_handle<> handle{};
    };
    std::vector<PendingWaiter*> waiters;

    struct WaitAwaiter
    {
      FakePendingSessionMaker& owner;
      PendingWaiter waiter;

      bool
      await_ready() const noexcept
      {
        return false;
      }

      void
      await_suspend(std::coroutine_handle<> h)
      {
        std::scoped_lock lock{owner.mutex};
        waiter.handle = h;
        owner.waiters.push_back(&waiter);
      }

      llarp::SessionResult
      await_resume() const noexcept
      {
        return waiter.result;
      }
    };

    bool
    OnSessionEstablished(llarp::ILinkSession*) override
    {
      return true;
    }

    void
    OnConnectTimeout(llarp::ILinkSession*) override
    {}

    llarp::runtime::Task<llarp::SessionResult>
    CreateSessionTo(llarp::RouterID router) override
    {
      createCalls.fetch_add(1, std::memory_order_seq_cst);
      co_return co_await WaitAwaiter{.owner = *this, .waiter = {.router = router}};
    }

    llarp::runtime::Task<llarp::SessionResult>
    CreateSessionTo(llarp::RouterContact rc) override
    {
      return CreateSessionTo(llarp::RouterID{rc.pubkey});
    }

    void
    MakeSessionTo(llarp::RouterID) override
    {}

    llarp::runtime::Task<bool>
    HavePendingSessionTo(const llarp::RouterID&) const override
    {
      co_return true;
    }

    llarp::runtime::Task<void>
    ConnectToRandomRouters(int) override
    {
      co_return;
    }

    llarp::runtime::Task<bool>
    ShouldConnectTo(llarp::RouterID) const override
    {
      co_return true;
    }

    size_t
    WaiterCount()
    {
      std::scoped_lock lock{mutex};
      return waiters.size();
    }

    void
    ResolveAll(llarp::SessionResult result)
    {
      std::vector<PendingWaiter*> moved;
      {
        std::scoped_lock lock{mutex};
        moved.swap(waiters);
      }
      for (auto* w : moved)
      {
        w->result = result;
        if (auto h = std::exchange(w->handle, {}))
          h.resume();
      }
    }
  };
}  // namespace

TEST_CASE_METHOD(
    llarp::test::LlarpTest<>,
    "OutboundMessageHandler::QueueMessage returns NoLink when actor stops in flight",
    "[router][omh][m4]")
{
  OMHTestFixture fx;
  llarp::PathID_t path{};
  llarp::Randomize(path);
  const auto msg = MakeRelayMsg(path, 256, 0);

  SECTION("Actor stops before initial schedule completes")
  {
    llarp::OutboundMessageHandler localOmh;
    localOmh.Init(&fx.router);
    localOmh.startActor();
    auto& localActor = localOmh.actor();

    llarp::runtime::Actor callerActor;
    callerActor.start("m4-caller");

    std::promise<void> entered;
    auto enteredFut = entered.get_future();
    std::promise<void> release;
    auto releaseFut = release.get_future().share();
    localActor.dispatch([&entered, releaseFut]() mutable -> llarp::runtime::Task<void> {
      entered.set_value();
      releaseFut.wait();
      co_return;
    });
    enteredFut.wait();

    std::promise<llarp::SendStatus> statusPromise;
    auto statusFut = statusPromise.get_future();
    callerActor.dispatch([&]() -> llarp::runtime::Task<void> {
      try
      {
        statusPromise.set_value(co_await localOmh.QueueMessage(fx.peer.id(), msg));
      }
      catch (...)
      {
        statusPromise.set_exception(std::current_exception());
      }
    });
    std::this_thread::sleep_for(20ms);

    std::thread stopper([&localOmh] { localOmh.stopActor(); });
    while (localActor.running())
      std::this_thread::yield();
    std::this_thread::sleep_for(5ms);
    release.set_value();
    stopper.join();

    REQUIRE(statusFut.get() == llarp::SendStatus::NoLink);
    callerActor.stop();
  }

  SECTION("Actor stops while LookupSession is in flight")
  {
    llarp::OutboundMessageHandler localOmh;
    localOmh.Init(&fx.router);
    localOmh.startActor();
    auto& localActor = localOmh.actor();
    auto& linkActor = fx.link->actor();

    llarp::runtime::Actor callerActor;
    callerActor.start("m4-caller-2");

    std::promise<void> linkEntered;
    auto linkEnteredFut = linkEntered.get_future();
    std::promise<void> linkRelease;
    auto linkReleaseFut = linkRelease.get_future().share();
    linkActor.dispatch([&linkEntered, linkReleaseFut]() mutable -> llarp::runtime::Task<void> {
      linkEntered.set_value();
      linkReleaseFut.wait();
      co_return;
    });
    linkEnteredFut.wait();

    std::promise<llarp::SendStatus> statusPromise;
    auto statusFut = statusPromise.get_future();
    callerActor.dispatch([&]() -> llarp::runtime::Task<void> {
      try
      {
        statusPromise.set_value(co_await localOmh.QueueMessage(fx.peer.id(), msg));
      }
      catch (...)
      {
        statusPromise.set_exception(std::current_exception());
      }
    });
    std::this_thread::sleep_for(20ms);

    std::promise<void> omhEntered;
    auto omhEnteredFut = omhEntered.get_future();
    std::promise<void> omhRelease;
    auto omhReleaseFut = omhRelease.get_future().share();
    localActor.dispatch([&omhEntered, omhReleaseFut]() mutable -> llarp::runtime::Task<void> {
      omhEntered.set_value();
      omhReleaseFut.wait();
      co_return;
    });
    omhEnteredFut.wait();

    linkRelease.set_value();
    llarp::test::wait_idle(linkActor);

    std::thread stopper([&localOmh] { localOmh.stopActor(); });
    while (localActor.running())
      std::this_thread::yield();
    std::this_thread::sleep_for(5ms);
    omhRelease.set_value();
    stopper.join();

    REQUIRE(statusFut.get() == llarp::SendStatus::NoLink);
    callerActor.stop();
  }
}

TEST_CASE_METHOD(
    llarp::test::LlarpTest<>,
    "OutboundMessageHandler enforces SessionIsAllowed for established relay sessions",
    "[router][omh][m5]")
{
  OMHTestFixture fx;
  // Make peer.rc look like a public relay so ILinkSession::IsRelay() is true and LookupSession
  // returns is_client = std::optional<bool>{false}.
  llarp::test::KeyedRC relayPeer = llarp::test::MakeKeyedRC();
  llarp::AddressInfo ai;
  ai.dialect = "fake";
  ai.fromSockAddr(llarp::SockAddr{1, 2, 3, 4, llarp::huint16_t{1090}});
  ai.rank = 1;
  ai.pubkey = relayPeer.encryption.toPublic();
  relayPeer.rc.addrs.push_back(ai);
  REQUIRE(relayPeer.rc.IsPublicRouter());
  auto relaySession = std::make_shared<FakeLinkSession>(relayPeer.rc, fx.link.get());
  REQUIRE(relaySession->IsRelay());
  fx.link->RegisterSession(relayPeer.id(), relaySession);

  // Restrict strict connect pubkeys to a different peer so relayPeer.id() is disallowed.
  const auto allowedPeer = llarp::test::MakeKeyedRC();
  fx.router._rcLookupHandler.Init(
      fx.router.dht(),
      fx.router.nodedb(),
      &fx.router.hiddenServiceContext(),
      {allowedPeer.id()},
      {},
      false);
  REQUIRE_FALSE(fx.router.rcLookupHandler().SessionIsAllowed(relayPeer.id()));

  auto& omhActor = fx.omh.actor();
  llarp::PathID_t path{};
  llarp::Randomize(path);
  const auto msg = MakeRelayMsg(path, 256, 0);

  REQUIRE_FALSE(
      llarp::test::run_on(omhActor, fx.omh.QueueMessageNoWait(relayPeer.id(), msg)));
  REQUIRE(
      llarp::test::run_on(omhActor, fx.omh.QueueMessage(relayPeer.id(), msg))
      == llarp::SendStatus::InvalidRouter);

  fx.router._rcLookupHandler.Init(
      fx.router.dht(),
      fx.router.nodedb(),
      &fx.router.hiddenServiceContext(),
      {relayPeer.id()},
      {},
      false);
  REQUIRE(llarp::test::run_on(omhActor, fx.omh.QueueMessageNoWait(relayPeer.id(), msg)));
}

TEST_CASE_METHOD(
    llarp::test::LlarpTest<>,
    "OutboundMessageHandler caps pendingSessionMessageQueues, filters removed paths, and routes "
    "flush through BQL",
    "[router][omh][m6]")
{
  OMHTestFixture fx;
  FakePendingSessionMaker sessionMaker;
  static_cast<llarp::LinkManager&>(fx.router.linkManager()).Init(&sessionMaker);

  auto newPeer = llarp::test::MakeKeyedRC();
  auto& omhActor = fx.omh.actor();

  SECTION("Per-peer pending session queue cap drops overflow and resolves waiter with Congestion")
  {
    llarp::PathID_t path{};
    llarp::Randomize(path);
    const auto msg = MakeRelayMsg(path, 256, 0);

    for (size_t i = 0; i < llarp::MAX_PENDING_SESSION_QUEUE_SIZE; ++i)
      REQUIRE(llarp::test::run_on(omhActor, fx.omh.QueueMessageNoWait(newPeer.id(), msg)));

    REQUIRE_FALSE(llarp::test::run_on(omhActor, fx.omh.QueueMessageNoWait(newPeer.id(), msg)));
    auto statsAfterNoWait = fx.omh.GetQueueStats();
    CHECK(statsAfterNoWait.dropped == 1);
    CHECK(statsAfterNoWait.tailDropped == 1);

    REQUIRE(
        llarp::test::run_on(omhActor, fx.omh.QueueMessage(newPeer.id(), msg))
        == llarp::SendStatus::Congestion);
    auto statsAfterWaiter = fx.omh.GetQueueStats();
    CHECK(statsAfterWaiter.dropped == 2);
    CHECK(statsAfterWaiter.tailDropped == 2);

    sessionMaker.ResolveAll(llarp::SessionResult::Timeout);
    llarp::test::wait_idle(omhActor);
  }

  SECTION("Removed paths are filtered before pending enqueue and before flush")
  {
    llarp::PathID_t alreadyDead{};
    llarp::Randomize(alreadyDead);
    llarp::test::run_on(omhActor, fx.omh.RemovePath(alreadyDead));
    const auto deadMsg = MakeRelayMsg(alreadyDead, 256, 0);
    REQUIRE_FALSE(llarp::test::run_on(omhActor, fx.omh.QueueMessageNoWait(newPeer.id(), deadMsg)));
    CHECK(sessionMaker.createCalls.load(std::memory_order_seq_cst) == 0);

    llarp::PathID_t removedWhilePending{};
    llarp::Randomize(removedWhilePending);
    const auto pendingMsg = MakeRelayMsg(removedWhilePending, 256, 0);
    std::promise<llarp::SendStatus> waiterStatus;
    auto waiterFut = waiterStatus.get_future();
    llarp::runtime::Actor callerActor;
    callerActor.start("m6-caller");
    callerActor.dispatch([&]() -> llarp::runtime::Task<void> {
      waiterStatus.set_value(co_await fx.omh.QueueMessage(newPeer.id(), pendingMsg));
    });
    const auto deadline = std::chrono::steady_clock::now() + 2s;
    while (sessionMaker.WaiterCount() == 0 and std::chrono::steady_clock::now() < deadline)
      std::this_thread::sleep_for(1ms);
    REQUIRE(sessionMaker.WaiterCount() == 1);

    REQUIRE(llarp::test::run_on(omhActor, fx.omh.QueueMessageNoWait(newPeer.id(), pendingMsg)));
    llarp::test::run_on(omhActor, fx.omh.RemovePath(removedWhilePending));

    auto newSession = std::make_shared<FakeLinkSession>(newPeer.rc, fx.link.get());
    fx.link->trackedSession = newSession;
    fx.link->RegisterSession(newPeer.id(), newSession);
    sessionMaker.ResolveAll(llarp::SessionResult::Establish);
    REQUIRE(waiterFut.get() == llarp::SendStatus::NoLink);

    fx.FlushOMH();
    llarp::test::wait_idle(fx.link->actor());
    fx.FlushOMH();
    REQUIRE(fx.link->SnapshotSent().empty());
    callerActor.stop();
  }

  SECTION("Flushed pending no-wait items flow through BQL instead of bursting directly")
  {
    llarp::PathID_t path{};
    llarp::Randomize(path);
    const auto msg = MakeRelayMsg(path, 256, 0);
    const size_t total = llarp::MAX_LINK_INFLIGHT_MESSAGES + 10;
    for (size_t i = 0; i < total; ++i)
      REQUIRE(llarp::test::run_on(omhActor, fx.omh.QueueMessageNoWait(newPeer.id(), msg)));

    const auto deadline = std::chrono::steady_clock::now() + 2s;
    while (sessionMaker.WaiterCount() == 0 and std::chrono::steady_clock::now() < deadline)
      std::this_thread::sleep_for(1ms);
    REQUIRE(sessionMaker.WaiterCount() == 1);

    auto newSession = std::make_shared<FakeLinkSession>(newPeer.rc, fx.link.get());
    newSession->backlog.store(llarp::MAX_LINK_INFLIGHT_MESSAGES, std::memory_order_seq_cst);
    fx.link->trackedSession = newSession;
    fx.link->RegisterSession(newPeer.id(), newSession);
    sessionMaker.ResolveAll(llarp::SessionResult::Establish);

    // Drain FinalizeSessionRequest, initial Pump, RefreshSessionCache, and follow-up Pump.
    for (int i = 0; i < 4; ++i)
    {
      fx.FlushOMH();
      llarp::test::wait_idle(fx.link->actor());
    }
    REQUIRE(fx.link->SnapshotSent().empty());

    // Free exactly 20 BQL slots and verify only 20 messages are dispatched.
    newSession->backlog.store(llarp::MAX_LINK_INFLIGHT_MESSAGES - 20, std::memory_order_seq_cst);
    for (int i = 0; i < 3; ++i)
    {
      fx.FlushOMH();
      llarp::test::wait_idle(fx.link->actor());
    }
    REQUIRE(fx.link->SnapshotSent().size() == 20);
  }
}

TEST_CASE_METHOD(
    llarp::test::LlarpTest<>,
    "OutboundMessageHandler active-only round-robin re-activates drained paths and fast-paths "
    "on-actor batch sends",
    "[router][omh][fastpath]")
{
  OMHTestFixture fx;
  auto& omhActor = fx.omh.actor();

  llarp::PathID_t pathA{};
  llarp::PathID_t pathB{};
  llarp::Randomize(pathA);
  llarp::Randomize(pathB);

  // Prime session cache with one regular message on pathA and drain completely.
  const auto warmMsg = MakeRelayMsg(pathA, 256, 0);
  REQUIRE(llarp::test::run_on(omhActor, fx.omh.QueueMessageNoWait(fx.peer.id(), warmMsg)));
  fx.FlushOMH();
  REQUIRE(fx.link->SnapshotSent().size() == 1);

  // Re-activate drained pathA and activate pathB via on-actor QueueMessagesNoWait,
  // verifying zero-suspend ready task and priority > 0 preemption over bulk frames.
  auto bulkA = MakeRelayMsg(pathA, 512, 0);
  auto ackA = MakeRelayMsg(pathA, 64, llarp::RELAY_ACK_PRIORITY);
  auto bulkB = MakeRelayMsg(pathB, 512, 0);

  bool readyA = false;
  bool readyB = false;
  llarp::test::run_fn(omhActor, [&] {
    const std::array<const llarp::ILinkMessage*, 2> batchA{&bulkA, &ackA};
    auto taskA = fx.omh.QueueMessagesNoWait(fx.peer.id(), batchA);
    readyA = taskA.await_ready();
    REQUIRE(taskA.await_resume());

    const llarp::ILinkMessage* batchBPtr = &bulkB;
    auto taskB = fx.omh.QueueMessagesNoWait(
        fx.peer.id(), std::span<const llarp::ILinkMessage* const>{&batchBPtr, 1});
    readyB = taskB.await_ready();
    REQUIRE(taskB.await_resume());
  });
  CHECK(readyA);
  CHECK(readyB);

  fx.FlushOMH();
  const auto sent = fx.link->SnapshotSent();
  REQUIRE(sent.size() == 4);
  // On pathA, priority ACK must precede the bulk frame enqueued before it.
  size_t ackIdx = 0;
  size_t bulkAIdx = 0;
  bool sawB = false;
  for (size_t i = 1; i < sent.size(); ++i)
  {
    if (sent[i].pathid == pathA and sent[i].priority == llarp::RELAY_ACK_PRIORITY)
      ackIdx = i;
    else if (sent[i].pathid == pathA and sent[i].priority == 0)
      bulkAIdx = i;
    else if (sent[i].pathid == pathB)
      sawB = true;
  }
  CHECK(ackIdx > 0);
  CHECK(bulkAIdx > ackIdx);
  CHECK(sawB);
}

TEST_CASE(
    "OutboundMessageHandler stopActor safely clears state on a running shared actor",
    "[router][outbound]")
{
  OMHTestFixture fx;
  // Shared actor stays running throughout stopActor().
  llarp::runtime::Actor sharedActor;
  sharedActor.start("test-omh-shared");

  llarp::OutboundMessageHandler omh;
  omh.Init(&fx.router, &sharedActor);
  omh.startActor();

  llarp::PathID_t pid{};
  llarp::Randomize(pid);
  const auto msg = MakeRelayMsg(pid, 128, 0);

  std::promise<llarp::SendStatus> statusProm;
  auto statusFut = statusProm.get_future();
  sharedActor.dispatch(
      [&omh, id = fx.peer.id(), msg, &statusProm]() -> llarp::runtime::Task<void> {
        const auto st = co_await omh.QueueMessage(id, msg);
        statusProm.set_value(st);
      });
  llarp::test::wait_idle(sharedActor);

  // Calling stopActor() from a non-actor thread while sharedActor is still running must
  // hop onto sharedActor, clear state, and resolve any pending waiter cleanly.
  REQUIRE_NOTHROW(omh.stopActor());
  REQUIRE(statusFut.wait_for(5s) == std::future_status::ready);
  const auto st = statusFut.get();
  CHECK((st == llarp::SendStatus::NoLink or st == llarp::SendStatus::Success));
  CHECK(sharedActor.running());

  sharedActor.stop();
}
