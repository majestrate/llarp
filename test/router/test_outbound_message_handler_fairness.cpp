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
#include <map>
#include <memory>
#include <mutex>
#include <thread>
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
  };

  struct FakeLinkLayer final : public llarp::ILinkLayer
  {
    std::mutex mutex;
    std::vector<RecordedSend> sent;
    std::shared_ptr<FakeLinkSession> trackedSession;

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
      if (trackedSession)
        trackedSession->backlog.fetch_add(batch.size(), std::memory_order_seq_cst);
      std::scoped_lock lock{mutex};
      for (const auto& item : batch)
      {
        llarp::RelayUpstreamMessage decoded{};
        auto span = std::span<const byte_t>{item.message};
        llarp::PathID_t pid{};
        try
        {
          llarp::serialize::Decode(span, decoded);
          pid = decoded.pathid;
        }
        catch (const std::exception&)
        {
          pid.Zero();
        }
        sent.push_back(RecordedSend{
            .remote = remote,
            .pathid = pid,
            .encodedSize = item.message.size(),
            .priority = item.priority});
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
  REQUIRE(llarp::util::MaxMinRatio(counts) <= 1.05);

  // Now test return ACK priority on a single path: enqueue bulk data followed by ACK-priority
  // frames while backpressured, then release 6 slots and confirm all 4 ACKs go out first.
  fx.session->backlog.store(llarp::MAX_LINK_INFLIGHT_MESSAGES, std::memory_order_seq_cst);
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

  const size_t beforeAckRelease = fx.link->SnapshotSent().size();
  fx.session->backlog.store(llarp::MAX_LINK_INFLIGHT_MESSAGES - 6, std::memory_order_seq_cst);
  fx.FlushOMH();

  auto afterAck = fx.link->SnapshotSent();
  size_t ackPathDispatched = 0;
  size_t ackPriorityCount = 0;
  for (size_t i = beforeAckRelease; i < afterAck.size(); ++i)
  {
    if (afterAck[i].pathid == ackPath)
    {
      ++ackPathDispatched;
      if (afterAck[i].priority == llarp::RELAY_ACK_PRIORITY)
        ++ackPriorityCount;
    }
  }
  REQUIRE(ackPathDispatched > 0);
  REQUIRE(ackPriorityCount == ackPathDispatched);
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
  //    while oversized bulk frames on a separate path experience CoDel drops (at most 1 per turn).
  llarp::PathID_t smallPath{};
  llarp::Randomize(smallPath);
  llarp::PathID_t bulkPath{};
  llarp::Randomize(bulkPath);

  const auto smallRelay = MakeRelayMsg(smallPath, 256, 0);
  const auto largeRelay = MakeRelayMsg(bulkPath, 1400, 0);
  constexpr size_t kCount = 12;
  for (size_t i = 0; i < kCount; ++i)
  {
    REQUIRE(
        llarp::test::run_on(fx.omh.actor(), fx.omh.QueueMessageNoWait(fx.peer.id(), smallRelay)));
    REQUIRE(
        llarp::test::run_on(fx.omh.actor(), fx.omh.QueueMessageNoWait(fx.peer.id(), largeRelay)));
  }

  // Wait past CoDel's 10ms target to arm firstAboveTime on initial dequeue, then wait past the
  // 100ms interval so both queues enter dropping state.
  std::this_thread::sleep_for(20ms);
  fx.session->backlog.store(llarp::MAX_LINK_INFLIGHT_MESSAGES - 2, std::memory_order_seq_cst);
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
