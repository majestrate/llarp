#include <llarp/config/key_manager.hpp>
#include <llarp/iwp/hasher.hpp>
#include <llarp/iwp/linklayer.hpp>
#include <llarp/iwp/message_buffer.hpp>
#include <llarp/iwp/session.hpp>
#include <llarp/iwp/worker.hpp>
#include <llarp/crypto/crypto_libsodium.hpp>
#include <llarp/ev/ev.hpp>
#include <llarp/ev/udp_handle.hpp>
#include <llarp/link/link_manager.hpp>
#include <llarp/messages/link_intro.hpp>
#include <llarp/messages/relay_status.hpp>
#include <llarp/path/transit_hop.hpp>
#include <llarp/router/i_outbound_message_handler.hpp>
#include <llarp/router/router.hpp>
#include <mocks/mock_hasher.hpp>
#include <llarp/util/compare_ptr.hpp>
#include <llarp/util/priority_queue.hpp>
#include <llarp/util/thread/queue.hpp>
#include <llarp/util/time.hpp>

#include <actor_test_util.hpp>
#include <catch2/catch.hpp>

#include <algorithm>
#include <array>
#include <cstring>
#include <memory>
#include <thread>
#include <vector>

using namespace llarp;
using namespace llarp::iwp;

TEST_CASE("IWP OutboundMessage ACK bitmask is monotonic after first ACK", "[iwp]")
{
  ILinkSession::Message_t data(FragmentSize * 4, byte_t{0x42});
  const auto now = time_now_ms();
  OutboundMessage msg{1, std::move(data), now, nullptr, 0};

  // Initial state assumes fragment 0 was sent in XMIT
  REQUIRE(msg.m_Acks.test(0));
  REQUIRE_FALSE(msg.m_ReceivedACK);

  // First ACK from peer is authoritative (e.g. if XMIT was somehow missed, bit 0 can be 0)
  msg.Ack(0b0000'0110);
  REQUIRE(msg.m_ReceivedACK);
  REQUIRE_FALSE(msg.m_Acks.test(0));
  REQUIRE(msg.m_Acks.test(1));
  REQUIRE(msg.m_Acks.test(2));
  REQUIRE_FALSE(msg.m_Acks.test(3));

  // Newer ACK adds fragments 0 and 3
  msg.Ack(0b0000'1111);
  REQUIRE(msg.IsTransmitted());

  // Reordered older ACK must not clear already-acked fragments
  msg.Ack(0b0000'0110);
  REQUIRE(msg.IsTransmitted());
}

namespace
{
  struct DirectWaiterAwaiter
  {
    ILinkSession::DeliveryResolver& resolver;

    bool
    await_ready() const noexcept
    {
      return false;
    }

    void
    await_suspend(std::coroutine_handle<> h) const noexcept
    {
      resolver.handle = h;
    }

    ILinkSession::DeliveryStatus
    await_resume() const noexcept
    {
      return resolver.status;
    }
  };

  void
  AwaitDelivery(
      runtime::Actor& actor,
      ILinkSession::DeliveryResolver& resolver,
      std::function<void(ILinkSession::DeliveryStatus)> on_done)
  {
    actor.dispatch([&resolver, cb = std::move(on_done)]() mutable -> runtime::Task<void> {
      const auto st = co_await DirectWaiterAwaiter{resolver};
      cb(st);
    });
  }

  void
  SendAndTrack(
      runtime::Actor& actor,
      std::shared_ptr<iwp::Session> session,
      ILinkSession::Message_t msg,
      std::function<void(ILinkSession::DeliveryStatus)> on_done)
  {
    actor.dispatch(
        [s = std::move(session),
         m = std::move(msg),
         cb = std::move(on_done)]() mutable -> runtime::Task<void> {
          const auto st = co_await s->SendMessageBuffer(std::move(m), 0);
          cb(st);
        });
  }
}  // namespace

TEST_CASE("IWP OutboundMessage InformTimeout delivers eDeliveryTimeout", "[iwp]")
{
  runtime::Actor actor;
  actor.start("iwp-timeout");
  ILinkSession::DeliveryStatus got = ILinkSession::DeliveryStatus::eDeliverySuccess;
  ILinkSession::DeliveryResolver resolver{};
  AwaitDelivery(actor, resolver, [&](ILinkSession::DeliveryStatus st) { got = st; });
  llarp::test::wait_idle(actor);
  ILinkSession::Message_t data(64, byte_t{0x11});
  OutboundMessage msg{2, std::move(data), time_now_ms(), &resolver, 0};

  llarp::test::run_fn(actor, [&] { msg.InformTimeout(); });
  REQUIRE(got == ILinkSession::DeliveryStatus::eDeliveryTimeout);
}

TEST_CASE("EventLoop time_now matches llarp::time_now_ms clock domain", "[ev][iwp]")
{
  auto loop = EventLoop::create(1);
  const auto ev_now = loop->time_now();
  const auto sys_now = llarp::time_now_ms();
  const auto diff = ev_now > sys_now ? (ev_now - sys_now) : (sys_now - ev_now);
  REQUIRE(diff < 5s);
}

TEST_CASE("IWP min-heap queues pop oldest msgid first", "[iwp]")
{
  util::descending_priority_queue<Hasher::VerifyResult> verified;
  for (uint64_t id : {5ULL, 1ULL, 4ULL, 2ULL, 3ULL})
    verified.emplace(Hasher::VerifyResult{{}, id, true});

  std::vector<uint64_t> out;
  while (not verified.empty())
  {
    out.push_back(verified.top().msgid);
    verified.pop();
  }
  REQUIRE(out == std::vector<uint64_t>{1, 2, 3, 4, 5});

  const auto now = time_now_ms();
  OutboundMessage m1{10, ILinkSession::Message_t(16), now, nullptr, 0};
  OutboundMessage m2{2, ILinkSession::Message_t(16), now, nullptr, 0};
  OutboundMessage m3{5, ILinkSession::Message_t(16), now, nullptr, 1};
  OutboundMessage m4{1, ILinkSession::Message_t(16), now, nullptr, 1};

  std::priority_queue<
      OutboundMessage*,
      std::vector<OutboundMessage*>,
      ComparePtr<OutboundMessage*, std::greater<>>>
      resend;
  for (auto* m : {&m1, &m2, &m3, &m4})
    resend.push(m);

  std::vector<uint64_t> resend_order;
  while (not resend.empty())
  {
    resend_order.push_back(resend.top()->m_MsgID);
    resend.pop();
  }
  // Higher resend priority first (1 before 0), then ascending msgid
  REQUIRE(resend_order == std::vector<uint64_t>{1, 5, 2, 10});
}

namespace
{
  class NoopUDPHandle final : public llarp::UDPHandle
  {
    std::optional<llarp::SockAddr> m_Addr;

   public:
    NoopUDPHandle() = default;

    bool
    listen(const llarp::SockAddr& addr) override
    {
      m_Addr = addr;
      return true;
    }

    std::optional<llarp::SockAddr>
    LocalAddr() const override
    {
      return m_Addr;
    }

    llarp::runtime::Task<bool>
    send(const llarp::SockAddr&, std::span<const byte_t>) override
    {
      co_return true;
    }

    llarp::runtime::Task<std::vector<llarp::UDPPacket>>
    recv() override
    {
      co_return std::vector<llarp::UDPPacket>{};
    }

    void
    close() override
    {}
  };

  class NoopWakeup final : public llarp::EventLoopWakeup
  {
   public:
    void
    Trigger() override
    {}

    void
    Stop() override
    {}

    llarp::runtime::Task<bool>
    Wait() override
    {
      co_return false;
    }
  };

  class NoopRepeater final : public llarp::EventLoopRepeater
  {
   public:
    void
    start(llarp_time_t) override
    {}

    llarp::runtime::Task<bool>
    Wait() override
    {
      co_return false;
    }

    void
    stop() override
    {}
  };

  class NoopTicker final : public llarp::EventLoopTicker
  {
   public:
    llarp::runtime::Task<bool>
    Wait() override
    {
      co_return false;
    }

    void
    stop() override
    {}
  };

  class TestEventLoop final : public llarp::EventLoop
  {
   public:
    void
    run() override
    {}

    bool
    running() const override
    {
      return false;
    }

    llarp_time_t
    time_now() const override
    {
      return llarp::time_now_ms();
    }

    llarp::runtime::Task<void>
    schedule_soon() override
    {
      co_return;
    }

    llarp::runtime::Task<void>
    sleep(llarp_time_t, llarp::runtime::Actor&) override
    {
      co_return;
    }

    std::shared_ptr<EventLoopPoller>
    add_poller(int) override
    {
      return nullptr;
    }

    llarp::runtime::AsyncGenerator<net::IPPacket>
    add_network_interface(std::shared_ptr<vpn::NetworkInterface>) override
    {
      co_return;
    }

    std::shared_ptr<EventLoopTicker>
    make_ticker() override
    {
      return std::make_shared<NoopTicker>();
    }

    void
    stop() override
    {}

    std::shared_ptr<UDPHandle>
    make_udp() override
    {
      return std::make_shared<NoopUDPHandle>();
    }

    std::shared_ptr<EventLoopWakeup>
    make_waker() override
    {
      return std::make_shared<NoopWakeup>();
    }

    std::shared_ptr<EventLoopRepeater>
    make_repeater() override
    {
      return std::make_shared<NoopRepeater>();
    }

    bool
    inEventLoop() const override
    {
      return true;
    }

    void
    wakeup() override
    {}

    llarp::runtime::Task<void>
    schedule_work() override
    {
      co_return;
    }

    llarp::runtime::Task<void>
    schedule_slow_work() override
    {
      co_return;
    }

    size_t
    num_worker_threads() const override
    {
      return 1;
    }

    TCPConnectionPool&
    connection_pool() override
    {
      throw std::logic_error{"unused in test"};
    }
  };

  struct IWPSessionTestFixture
  {
    sodium::CryptoLibSodium crypto;
    CryptoManager cryptoManager{&crypto};
    EventLoop_ptr loop;
    std::unique_ptr<mocks::HasherRouter> router;
    struct StubLinkEventHandler final : ILinkEventHandler
    {
      const RouterContact& rc;
      std::function<void(RouterContact, RouterContact)> onReneg;
      std::function<void(std::span<const byte_t>)> onLinkMsg;

      explicit StubLinkEventHandler(const RouterContact& r) : rc{r}
      {}

      const RouterContact&
      GetOurRC() const override
      {
        return rc;
      }

      runtime::Task<bool>
      HandleLinkMessage(std::shared_ptr<ILinkSession>, std::span<const byte_t> data) override
      {
        if (onLinkMsg)
          onLinkMsg(data);
        co_return true;
      }

      runtime::Task<bool>
      SignLinkBuffer(Signature&, std::span<const byte_t>) override
      {
        co_return true;
      }

      runtime::Task<void>
      OnSessionEstablished(std::shared_ptr<ILinkSession>, bool) override
      {
        co_return;
      }

      runtime::Task<void>
      OnSessionRenegotiate(RouterContact newrc, RouterContact oldrc) override
      {
        if (onReneg)
          onReneg(std::move(newrc), std::move(oldrc));
        co_return;
      }

      runtime::Task<void>
      OnConnectionTimedOut(std::shared_ptr<ILinkSession>) override
      {
        co_return;
      }

      runtime::Task<void>
      OnSessionClosed(RouterID) override
      {
        co_return;
      }

      void
      OnPumpDone() override
      {}
    };

    RouterContact localRC;
    RouterContact remoteRC;
    AddressInfo remoteAI;
    StubLinkEventHandler linkEvents{localRC};
    runtime::Actor workerActor;
    std::shared_ptr<iwp::LinkLayer> linkLayer;
    std::shared_ptr<iwp::Session> session;

    IWPSessionTestFixture()
    {
      loop = std::make_shared<TestEventLoop>();
      router = std::make_unique<mocks::HasherRouter>(loop, nullptr);

      auto keyManager = std::make_shared<KeyManager>();
      keyManager->identityKey.Zero();
      keyManager->encryptionKey.Zero();
      keyManager->transportKey.Zero();
      crypto.identity_keygen(keyManager->identityKey);
      crypto.encryption_keygen(keyManager->encryptionKey);
      crypto.encryption_keygen(keyManager->transportKey);

      localRC.pubkey = keyManager->identityKey.toPublic();
      localRC.enckey = keyManager->encryptionKey.toPublic();

      SecretKey remoteId;
      SecretKey remoteEnc;
      crypto.identity_keygen(remoteId);
      crypto.encryption_keygen(remoteEnc);
      remoteRC.pubkey = remoteId.toPublic();
      remoteRC.enckey = remoteEnc.toPublic();
      remoteAI.fromSockAddr(SockAddr{10, 0, 0, 2, huint16_t{1090}});
      remoteAI.dialect = "iwp";
      remoteAI.pubkey = remoteEnc.toPublic();
      remoteAI.rank = 2;

      workerActor.start("iwp-test-worker");
      linkLayer = std::make_shared<iwp::LinkLayer>(
          keyManager, router->loop(), linkEvents, workerActor, false);

      linkLayer->Bind(router.get(), SockAddr{10, 0, 0, 1, huint16_t{1090}});
      session = std::make_shared<iwp::Session>(linkLayer.get(), remoteRC, remoteAI);
      auto& linkActor = linkLayer->actor();
      linkActor.start("iwp-test-link");
    }

    ~IWPSessionTestFixture()
    {
      if (linkLayer)
        linkLayer->actor().stop();
      workerActor.stop();
    }
  };
}  // namespace

TEST_CASE(
    "IWP OutboundMessage completion handlers clear before invocation and survive reentrancy",
    "[iwp]")
{
  const auto now = time_now_ms();

  SECTION("InformTimeout does not double-fire or UAF when callback destroys message")
  {
    runtime::Actor actor;
    actor.start("iwp-timeout");
    int calls = 0;
    std::unique_ptr<OutboundMessage> msg;
    ILinkSession::DeliveryResolver resolver{};
    AwaitDelivery(actor, resolver, [&](ILinkSession::DeliveryStatus st) {
      REQUIRE(st == ILinkSession::DeliveryStatus::eDeliveryTimeout);
      ++calls;
      if (msg)
      {
        msg->InformTimeout();
        msg->Completed();
        msg.reset();
      }
    });
    llarp::test::wait_idle(actor);
    msg = std::make_unique<OutboundMessage>(
        1, ILinkSession::Message_t(32, byte_t{0xaa}), now, &resolver, 0);

    llarp::test::run_fn(actor, [&] { msg->InformTimeout(); });
    REQUIRE(calls == 1);
    REQUIRE(msg == nullptr);
  }

  SECTION("Completed does not double-fire or UAF when callback destroys message")
  {
    runtime::Actor actor;
    actor.start("iwp-complete");
    int calls = 0;
    std::unique_ptr<OutboundMessage> msg;
    ILinkSession::DeliveryResolver resolver{};
    AwaitDelivery(actor, resolver, [&](ILinkSession::DeliveryStatus st) {
      REQUIRE(st == ILinkSession::DeliveryStatus::eDeliverySuccess);
      ++calls;
      if (msg)
      {
        msg->Completed();
        msg->InformTimeout();
        msg.reset();
      }
    });
    llarp::test::wait_idle(actor);
    msg = std::make_unique<OutboundMessage>(
        2, ILinkSession::Message_t(32, byte_t{0xbb}), now, &resolver, 0);

    llarp::test::run_fn(actor, [&] { msg->Completed(); });
    REQUIRE(calls == 1);
    REQUIRE(msg == nullptr);
  }
}

namespace llarp::iwp
{
  struct SessionTestPeer
  {
    static runtime::Task<void>
    HandleACKS(Session& s, const ILinkSession::Packet_t& pkt)
    {
      s.HandleACKS(pkt, s.m_Parent.Now());
      return runtime::make_ready_task();
    }

    static void
    HandleMACK(Session& s, const ILinkSession::Packet_t& pkt)
    {
      s.HandleMACK(pkt);
    }

    static void
    SetStartedAt(Session& s, uint64_t txid, llarp_time_t started)
    {
      s.m_TXMsgs.at(txid).m_StartedAt = started;
    }

    static Session::DecryptResult
    Decrypt(Session& s, ILinkSession::Packet_t& pkt)
    {
      return s.DecryptMessageInPlace(pkt);
    }

    static size_t
    PriorityEncryptCount(const Session& s)
    {
      return s.m_EncryptPriorityNext.size();
    }

    static size_t
    BulkEncryptCount(const Session& s)
    {
      return s.m_EncryptNext.size();
    }

    static std::vector<ILinkSession::Packet_t>
    TakeBulkCryptoQueue(Session& s)
    {
      return s.TakeBulkCryptoQueue();
    }

    static bool
    IsClosed(const Session& s)
    {
      return s.m_State == Session::State::Closed;
    }

    static runtime::Task<bool>
    HandleGotIntroAck(Session& s, ILinkSession::Packet_t pkt)
    {
      return s.HandleGotIntroAck(std::move(pkt));
    }

    static uint64_t
    TotalDroppedTX(const Session& s)
    {
      return s.m_Stats.totalDroppedTX.load(std::memory_order_acquire);
    }

    static bool
    IsBackpressured(const Session& s)
    {
      return s.m_Backpressured.load(std::memory_order_acquire);
    }

    static void
    HashPendingForQueueTest(Session& s)
    {
      auto toHash = std::exchange(s.m_ToHash, {});
      for (auto msgid : toHash)
      {
        if (auto itr = s.m_TXMsgs.find(msgid); itr != s.m_TXMsgs.end())
        {
          auto& msg = itr->second;
          CryptoManager::instance()->shorthash(
              msg.m_Digest, std::span<const byte_t>{msg.data(), msg.size()});
          s.QueueHashedMessage(msg);
        }
      }
    }

    static void
    FillTXToBulkLimit(Session& s)
    {
      const auto now = s.m_Parent.Now();
      while (s.m_TXMsgs.size() < MaxSendQueueSize)
      {
        const auto id = s.m_TXID++;
        s.m_TXMsgs.emplace(
            id, OutboundMessage{id, ILinkSession::Message_t(64, byte_t{0x01}), now, nullptr, 0});
      }
      s.UpdateTXBacklog(false);
    }

    static void
    EnqueueDeferredTX(
        std::shared_ptr<Session> s,
        const EventLoop_ptr& loop,
        std::vector<ILinkSession::Packet_t> pkts)
    {
      EncryptWorker::EnqueueDeferredTX(std::move(s), loop, std::move(pkts));
    }

    static uint64_t
    DeferredUDPCount(const Session& s)
    {
      return s.m_DeferredUDPCount.load(std::memory_order_acquire);
    }

    static uint64_t
    TXRateAccum(const Session& s)
    {
      return s.m_TXRate.load(std::memory_order_relaxed);
    }

    static llarp_time_t::rep
    LastTX(const Session& s)
    {
      return s.m_LastTX.load(std::memory_order_relaxed);
    }

    static void
    SetLastTX(Session& s, llarp_time_t::rep val)
    {
      s.m_LastTX.store(val, std::memory_order_relaxed);
    }

    static llarp_time_t
    LastRX(const Session& s)
    {
      return s.m_LastRX;
    }

    static void
    SetStateReady(Session& s)
    {
      s.m_LastRX = s.m_Parent.Now();
      s.m_State.store(Session::State::Ready, std::memory_order_release);
    }

    static void
    SetStateClosed(Session& s)
    {
      s.m_State.store(Session::State::Closed, std::memory_order_release);
    }

    static void
    SetStateLinkIntro(Session& s)
    {
      s.m_State.store(Session::State::LinkIntro, std::memory_order_release);
    }

    static runtime::Task<void>
    HandleRenegLIM(Session& s, LinkIntroMessage lim)
    {
      return s.HandleRenegLIM(std::move(lim));
    }

    static runtime::Task<bool>
    HandleGotIntro(Session& s, ILinkSession::Packet_t pkt)
    {
      return s.HandleGotIntro(std::move(pkt));
    }

    static const SharedSecret&
    SessionKey(const Session& s)
    {
      return s.m_SessionKey;
    }

    static void
    PutTXMessage(Session& s, uint64_t id, OutboundMessage msg)
    {
      s.m_TXMsgs.emplace(id, std::move(msg));
      s.UpdateTXBacklog(false);
    }

    static llarp_time_t
    TXLastFlush(const Session& s, uint64_t id)
    {
      return s.m_TXMsgs.at(id).m_LastFlush;
    }

    static std::vector<ILinkSession::Packet_t>
    TakeAllBulkPackets(Session& s)
    {
      return s.TakeBulkCryptoQueue();
    }

    static bool
    PushPlaintextRecv(Session& s, uint64_t seq, ILinkSession::Packet_t pkt)
    {
      const bool ok = s.m_PlaintextRecv.tryPushBack(Session::PlaintextEvent_t{seq, std::move(pkt)})
          == thread::QueueReturn::Success;
      if (ok)
        s.m_PlaintextEmpty.clear(std::memory_order_release);
      return ok;
    }

    static size_t
    PlaintextRecvCapacity(const Session& s)
    {
      return s.m_PlaintextRecv.capacity();
    }

    static size_t
    PlaintextQueueSize(const Session& s)
    {
      return s.m_PlaintextInOrder.size() + s.m_PlaintextQueue.size();
    }

    static void
    FillPlaintextQueue(Session& s, size_t count)
    {
      for (size_t i = 0; i < count; ++i)
        s.m_PlaintextQueue.emplace(i * 2 + 1, CreatePacket(Command::ePING, 0, 0, 0));
    }

    static void
    PrepareSingleSlotEncryptShard(EncryptWorker& w)
    {
      w.m_Shards.clear();
      w.m_Shards.emplace_back(std::make_unique<thread::Queue<EncryptWorker::WorkItem>>(1));
      w.m_NumShards.store(1, std::memory_order_release);
      w.m_Shards[0]->tryPushBack(EncryptWorker::WorkItem{});
    }

    static void
    ResetEncryptShards(EncryptWorker& w)
    {
      w.m_NumShards.store(0, std::memory_order_release);
      w.m_Shards.clear();
    }

    static size_t
    EncryptShardCount(const EncryptWorker& w)
    {
      return w.m_Shards.size();
    }

    static size_t
    EncryptNumShards(const EncryptWorker& w)
    {
      return w.m_NumShards.load(std::memory_order_acquire);
    }

    static void
    PrepareSingleSlotDecryptShard(DecryptWorker& w)
    {
      w.m_Shards.clear();
      w.m_Shards.emplace_back(std::make_unique<thread::Queue<DecryptWorker::WorkItem>>(1));
      w.m_NumShards.store(1, std::memory_order_release);
      w.m_Shards[0]->tryPushBack(DecryptWorker::WorkItem{});
    }

    static void
    ResetDecryptShards(DecryptWorker& w)
    {
      w.m_NumShards.store(0, std::memory_order_release);
      w.m_Shards.clear();
    }

    static size_t
    DecryptShardCount(const DecryptWorker& w)
    {
      return w.m_Shards.size();
    }

    static size_t
    DecryptNumShards(const DecryptWorker& w)
    {
      return w.m_NumShards.load(std::memory_order_acquire);
    }
  };

  struct LinkLayerTestPeer
  {
    static void
    FillPlaintextReady(LinkLayer& link)
    {
      while (link.m_PlaintextReady.tryPushBack(std::weak_ptr<Session>{})
             == thread::QueueReturn::Success)
      {
      }
    }

    static bool
    PlaintextOverflow(const LinkLayer& link)
    {
      return link.m_PlaintextOverflow.load(std::memory_order_acquire);
    }

    static void
    AddPending(LinkLayer& link, const SockAddr& addr, std::shared_ptr<ILinkSession> s)
    {
      link.m_Pending.emplace(addr, std::move(s));
    }

    static std::shared_ptr<ILinkSession>
    GetPending(const LinkLayer& link, const SockAddr& addr)
    {
      if (auto itr = link.m_Pending.find(addr); itr != link.m_Pending.end())
        return itr->second;
      return nullptr;
    }

    static size_t
    IntroReplayBucketIndex(const LinkLayer& link, const SockAddr& from)
    {
      return link.IntroReplayBucketIndex(from);
    }

    static AlignedBuffer<sizeof(uint64_t)>
    IntroBucketSalt(const LinkLayer& link)
    {
      return link.m_IntroReplay.bucketSalt;
    }

    static bool
    HasPrevIntroBucketSalt(const LinkLayer& link)
    {
      return link.m_IntroReplay.prevBucketSalt.has_value();
    }

    static LinkLayer::IntroRateBucket&
    RateBucketFor(LinkLayer& link, const SockAddr& from, llarp_time_t now)
    {
      link.MaybeRotateIntroBucketSalt(now);
      return link.m_IntroReplay.rateBuckets[link.IntroRateBucketIndex(from)];
    }

    static constexpr llarp_time_t IntroRateWindow = LinkLayer::IntroRateWindow;
    static constexpr size_t IntroReplayBodySize = LinkLayer::IntroReplayBodySize;
    static constexpr size_t IntroReplayNumBuckets = LinkLayer::IntroReplayNumBuckets;
    static constexpr size_t IntroReplayMaxItems = LinkLayer::IntroReplayMaxItems;
    static constexpr llarp_time_t IntroReplayRotateInterval = LinkLayer::IntroReplayRotateInterval;
    static constexpr llarp_time_t IntroBucketSaltRotateInterval =
        LinkLayer::IntroBucketSaltRotateInterval;
  };
}  // namespace llarp::iwp

TEST_CASE("IWP Session::Tick handles timeout callback calling Close() reentrantly", "[iwp]")
{
  IWPSessionTestFixture f;
  auto& linkActor = f.linkLayer->actor();

  SECTION("both messages timed out in same Tick")
  {
    int first_calls = 0;
    int second_calls = 0;
    ILinkSession::DeliveryStatus first_status = ILinkSession::DeliveryStatus::eDeliverySuccess;
    ILinkSession::DeliveryStatus second_status = ILinkSession::DeliveryStatus::eDeliverySuccess;

    SendAndTrack(
        linkActor,
        f.session,
        ILinkSession::Message_t(64, byte_t{0x01}),
        [&](ILinkSession::DeliveryStatus st) {
          ++first_calls;
          first_status = st;
          linkActor.dispatch([s = f.session] { return s->Close(); });
        });
    SendAndTrack(
        linkActor,
        f.session,
        ILinkSession::Message_t(64, byte_t{0x02}),
        [&](ILinkSession::DeliveryStatus st) {
          ++second_calls;
          second_status = st;
        });
    llarp::test::wait_idle(linkActor);

    const auto future = f.linkLayer->Now() + DeliveryTimeout + 10ms;
    linkActor.dispatch([s = f.session, future] { return s->Tick(future); });
    llarp::test::wait_idle(linkActor);

    REQUIRE(first_calls == 1);
    REQUIRE(second_calls == 1);
    REQUIRE(first_status == ILinkSession::DeliveryStatus::eDeliveryTimeout);
    REQUIRE(second_status == ILinkSession::DeliveryStatus::eDeliveryTimeout);
    REQUIRE(f.session->SendQueueBacklog() == 0);
    REQUIRE(f.session->TimedOut(future));
    REQUIRE(f.session->GetSessionStats().totalDroppedTX == 2);
  }

  SECTION("first message times out and closes session while second message is still fresh")
  {
    int first_calls = 0;
    int second_calls = 0;
    ILinkSession::DeliveryStatus first_status = ILinkSession::DeliveryStatus::eDeliverySuccess;
    ILinkSession::DeliveryStatus second_status = ILinkSession::DeliveryStatus::eDeliverySuccess;

    SendAndTrack(
        linkActor,
        f.session,
        ILinkSession::Message_t(64, byte_t{0x01}),
        [&](ILinkSession::DeliveryStatus st) {
          ++first_calls;
          first_status = st;
          linkActor.dispatch([s = f.session] { return s->Close(); });
        });
    SendAndTrack(
        linkActor,
        f.session,
        ILinkSession::Message_t(64, byte_t{0x02}),
        [&](ILinkSession::DeliveryStatus st) {
          ++second_calls;
          second_status = st;
        });
    llarp::test::wait_idle(linkActor);

    const auto now = f.linkLayer->Now();
    llarp::test::run_fn(
        linkActor, [&] { SessionTestPeer::SetStartedAt(*f.session, 1, now + DeliveryTimeout); });
    const auto future = now + DeliveryTimeout + 10ms;
    linkActor.dispatch([s = f.session, future] { return s->Tick(future); });
    llarp::test::wait_idle(linkActor);

    REQUIRE(first_calls == 1);
    REQUIRE(second_calls == 1);
    REQUIRE(first_status == ILinkSession::DeliveryStatus::eDeliveryTimeout);
    REQUIRE(second_status == ILinkSession::DeliveryStatus::eDeliveryTimeout);
    REQUIRE(f.session->SendQueueBacklog() == 0);
    REQUIRE(f.session->TimedOut(future));
    REQUIRE(f.session->GetSessionStats().totalDroppedTX == 2);
  }
}

TEST_CASE(
    "IWP Session::HandleACKS handles completion callback calling Close() reentrantly", "[iwp]")
{
  IWPSessionTestFixture f;
  auto& linkActor = f.linkLayer->actor();

  int first_calls = 0;
  int second_calls = 0;
  ILinkSession::DeliveryStatus first_status = ILinkSession::DeliveryStatus::eDeliveryTimeout;
  ILinkSession::DeliveryStatus second_status = ILinkSession::DeliveryStatus::eDeliverySuccess;

  SendAndTrack(
      linkActor,
      f.session,
      ILinkSession::Message_t(64, byte_t{0x01}),
      [&](ILinkSession::DeliveryStatus st) {
        ++first_calls;
        first_status = st;
        linkActor.dispatch([s = f.session] { return s->Close(); });
      });
  SendAndTrack(
      linkActor,
      f.session,
      ILinkSession::Message_t(64, byte_t{0x02}),
      [&](ILinkSession::DeliveryStatus st) {
        ++second_calls;
        second_status = st;
      });
  llarp::test::wait_idle(linkActor);

  auto ack = CreatePacket(Command::eACKS, 9, 0, 0);
  llarp::write_host_as_big(uint64_t{0}, ack.data() + CommandOverhead + PacketOverhead);
  ack[PacketOverhead + 10] = byte_t{0b0000'0001};

  linkActor.dispatch([s = f.session, &ack] { return SessionTestPeer::HandleACKS(*s, ack); });
  llarp::test::wait_idle(linkActor);

  REQUIRE(first_calls == 1);
  REQUIRE(second_calls == 1);
  REQUIRE(first_status == ILinkSession::DeliveryStatus::eDeliverySuccess);
  REQUIRE(second_status == ILinkSession::DeliveryStatus::eDeliveryTimeout);
  REQUIRE(f.session->SendQueueBacklog() == 0);
  REQUIRE(f.session->TimedOut(f.linkLayer->Now()));
  REQUIRE(f.session->GetSessionStats().totalAckedTX == 1);
  REQUIRE(f.session->GetSessionStats().totalDroppedTX == 1);
}

TEST_CASE(
    "IWP Session::HandleMACK handles completion callback calling Close() reentrantly", "[iwp]")
{
  IWPSessionTestFixture f;
  auto& linkActor = f.linkLayer->actor();

  std::array<int, 3> calls{0, 0, 0};
  std::array<ILinkSession::DeliveryStatus, 3> status{
      ILinkSession::DeliveryStatus::eDeliveryDropped,
      ILinkSession::DeliveryStatus::eDeliveryDropped,
      ILinkSession::DeliveryStatus::eDeliveryDropped};

  SendAndTrack(
      linkActor,
      f.session,
      ILinkSession::Message_t(64, byte_t{0x01}),
      [&](ILinkSession::DeliveryStatus st) {
        ++calls[0];
        status[0] = st;
        linkActor.dispatch([s = f.session] { return s->Close(); });
      });
  SendAndTrack(
      linkActor,
      f.session,
      ILinkSession::Message_t(64, byte_t{0x02}),
      [&](ILinkSession::DeliveryStatus st) {
        ++calls[1];
        status[1] = st;
      });
  SendAndTrack(
      linkActor,
      f.session,
      ILinkSession::Message_t(64, byte_t{0x03}),
      [&](ILinkSession::DeliveryStatus st) {
        ++calls[2];
        status[2] = st;
      });
  llarp::test::wait_idle(linkActor);

  auto mack = CreatePacket(Command::eMACK, 1 + (2 * sizeof(uint64_t)), 0, 0);
  mack[PacketOverhead + CommandOverhead] = byte_t{2};
  byte_t* ptr = mack.data() + PacketOverhead + CommandOverhead + 1;
  llarp::write_host_as_big(uint64_t{0}, ptr);
  llarp::write_host_as_big(uint64_t{1}, ptr + sizeof(uint64_t));

  llarp::test::run_fn(linkActor, [&] { SessionTestPeer::HandleMACK(*f.session, mack); });

  REQUIRE(calls[0] == 1);
  REQUIRE(calls[1] == 1);
  REQUIRE(calls[2] == 1);
  REQUIRE(status[0] == ILinkSession::DeliveryStatus::eDeliverySuccess);
  REQUIRE(status[1] == ILinkSession::DeliveryStatus::eDeliverySuccess);
  REQUIRE(status[2] == ILinkSession::DeliveryStatus::eDeliveryTimeout);
  REQUIRE(f.session->SendQueueBacklog() == 0);
  REQUIRE(f.session->TimedOut(f.linkLayer->Now()));
  REQUIRE(f.session->GetSessionStats().totalAckedTX == 2);
  REQUIRE(f.session->GetSessionStats().totalDroppedTX == 1);
}

TEST_CASE("IWP decrypt rejects short packets", "[iwp]")
{
  IWPSessionTestFixture f;
  ILinkSession::Packet_t pkt(PacketOverhead + CommandOverhead - 1, byte_t{0});
  REQUIRE(SessionTestPeer::Decrypt(*f.session, pkt) == iwp::Session::DecryptResult::Failed);
}

TEST_CASE(
    "IWP Session separates priority lane, groups bulk fragments, and accounts drops",
    "[iwp][fairness]")
{
  IWPSessionTestFixture f;
  auto& linkActor = f.linkLayer->actor();

  SECTION("priority frames route to priority lane while multi-fragment bulk stays grouped")
  {
    llarp::test::run_fn(linkActor, [&] {
      auto bulk1 = ILinkSession::Message_t(FragmentSize * 3, byte_t{0x11});
      auto bulk2 = ILinkSession::Message_t(FragmentSize * 2, byte_t{0x22});
      auto prio = ILinkSession::Message_t(256, byte_t{0x33});
      REQUIRE(f.session->QueueMessageBuffer(bulk1, 0));
      REQUIRE(f.session->QueueMessageBuffer(bulk2, 0));
      REQUIRE(f.session->QueueMessageBuffer(prio, llarp::RELAY_ACK_PRIORITY));
      SessionTestPeer::HashPendingForQueueTest(*f.session);
    });

    REQUIRE(SessionTestPeer::PriorityEncryptCount(*f.session) == 1);
    REQUIRE(SessionTestPeer::BulkEncryptCount(*f.session) == 5);
    auto bulk = SessionTestPeer::TakeBulkCryptoQueue(*f.session);
    REQUIRE(bulk.size() == 5);
    auto extract_txid = [](const ILinkSession::Packet_t& pkt) {
      return llarp::load_big_to_host<uint64_t>(pkt.data() + PacketOverhead + CommandOverhead + 2);
    };
    const uint64_t txid0 = extract_txid(bulk[0]);
    const uint64_t txid1 = extract_txid(bulk[3]);
    REQUIRE(txid0 != txid1);
    REQUIRE(extract_txid(bulk[1]) == txid0);
    REQUIRE(extract_txid(bulk[2]) == txid0);
    REQUIRE(extract_txid(bulk[4]) == txid1);
  }

  SECTION("bulk queue full accounts drops and backpressure while priority uses headroom")
  {
    llarp::test::run_fn(linkActor, [&] { SessionTestPeer::FillTXToBulkLimit(*f.session); });
    REQUIRE(f.session->SendQueueBacklog() == MaxSendQueueSize);
    REQUIRE(f.session->GetSessionStats().totalDroppedTX == 0);
    REQUIRE_FALSE(SessionTestPeer::IsBackpressured(*f.session));

    // Priority-0 bulk message at MaxSendQueueSize must be dropped, accounted, and set backpressure.
    llarp::test::run_fn(linkActor, [&] {
      auto bulk = ILinkSession::Message_t(256, byte_t{0x44});
      REQUIRE(f.session->QueueMessageBuffer(bulk, 0));
    });
    REQUIRE(f.session->SendQueueBacklog() == MaxSendQueueSize);
    REQUIRE(f.session->GetSessionStats().totalDroppedTX == 1);
    REQUIRE(SessionTestPeer::IsBackpressured(*f.session));

    // Priority > 0 (e.g., RELAY_ACK_PRIORITY) still gets accepted via dedicated priority headroom.
    llarp::test::run_fn(linkActor, [&] {
      auto prio = ILinkSession::Message_t(256, byte_t{0x55});
      REQUIRE(f.session->QueueMessageBuffer(prio, llarp::RELAY_ACK_PRIORITY));
    });
    REQUIRE(f.session->SendQueueBacklog() == MaxSendQueueSize + 1);
    REQUIRE(f.session->GetSessionStats().totalDroppedTX == 1);
  }

  SECTION(
      "bulk TX flushes fragments contiguously in TXID order without shorter messages overtaking")
  {
    std::vector<ILinkSession::Packet_t> wire;
    llarp::test::run_fn(linkActor, [&] {
      auto bulk0 = ILinkSession::Message_t(FragmentSize * 2 + 64, byte_t{0x10});
      auto bulk1 = ILinkSession::Message_t(512, byte_t{0x20});
      auto bulk2 = ILinkSession::Message_t(FragmentSize + 128, byte_t{0x30});
      REQUIRE(f.session->QueueMessageBuffer(bulk0, 0));
      REQUIRE(f.session->QueueMessageBuffer(bulk1, 0));
      REQUIRE(f.session->QueueMessageBuffer(bulk2, 0));
      SessionTestPeer::HashPendingForQueueTest(*f.session);
      wire = SessionTestPeer::TakeBulkCryptoQueue(*f.session);
    });

    auto pktMsgID = [](const ILinkSession::Packet_t& pkt) {
      return llarp::load_big_to_host<uint64_t>(
          pkt.data() + CommandOverhead + sizeof(uint16_t) + PacketOverhead);
    };
    REQUIRE(wire.size() == 6);
    REQUIRE(wire[0][PacketOverhead + 1] == Command::eXMIT);
    REQUIRE(pktMsgID(wire[0]) == 0);
    REQUIRE(wire[1][PacketOverhead + 1] == Command::eDATA);
    REQUIRE(pktMsgID(wire[1]) == 0);
    REQUIRE(wire[2][PacketOverhead + 1] == Command::eDATA);
    REQUIRE(pktMsgID(wire[2]) == 0);
    REQUIRE(wire[3][PacketOverhead + 1] == Command::eXMIT);
    REQUIRE(pktMsgID(wire[3]) == 1);
    REQUIRE(wire[4][PacketOverhead + 1] == Command::eXMIT);
    REQUIRE(pktMsgID(wire[4]) == 2);
    REQUIRE(wire[5][PacketOverhead + 1] == Command::eDATA);
    REQUIRE(pktMsgID(wire[5]) == 2);
  }
}

TEST_CASE("IWP gap ACK detection and faster NACK cooldown", "[iwp][fairness]")
{
  const auto t0 = time_now_ms();

  SECTION("InboundMessage detects missing lower fragments and rate-limits gap ACKs")
  {
    InboundMessage rx{7, static_cast<uint16_t>(FragmentSize * 3), ShortHash{}, t0};
    REQUIRE_FALSE(rx.HasFragmentGap());
    REQUIRE_FALSE(rx.ShouldSendGapACK(t0 + 100ms));

    std::vector<byte_t> frag(FragmentSize, byte_t{0xAA});
    // Receive fragment 2 before 0 and 1 -> gap exists.
    rx.HandleData(static_cast<uint16_t>(FragmentSize * 2), frag, t0);
    REQUIRE(rx.HasFragmentGap());
    // Rate-limited right after construction (m_LastACKSent == t0).
    REQUIRE_FALSE(rx.ShouldSendGapACK(t0 + 10ms));
    REQUIRE(rx.ShouldSendGapACK(t0 + 25ms));

    // Sending gap ACK resets cooldown.
    size_t sent = 0;
    rx.SendACKS([&](ILinkSession::Packet_t) { ++sent; }, t0 + 25ms);
    REQUIRE(sent == 1);
    REQUIRE_FALSE(rx.ShouldSendGapACK(t0 + 40ms));
    REQUIRE(rx.ShouldSendGapACK(t0 + 50ms));

    // Filling fragments 0 and 1 clears the gap.
    rx.HandleData(0, frag, t0 + 30ms);
    REQUIRE(rx.HasFragmentGap());
    rx.HandleData(static_cast<uint16_t>(FragmentSize), frag, t0 + 31ms);
    REQUIRE_FALSE(rx.HasFragmentGap());
    REQUIRE(rx.IsCompleted());
  }

  SECTION("OutboundMessage responds to NACKs after 50ms cooldown instead of 300ms")
  {
    OutboundMessage tx{8, ILinkSession::Message_t(64, byte_t{0xBB}), t0, nullptr, 0};
    tx.m_Digest[0] = byte_t{0x01};
    REQUIRE(tx.ShouldRespondToNACK(t0));
    tx.m_LastNACK = t0;
    REQUIRE_FALSE(tx.ShouldRespondToNACK(t0 + 49ms));
    REQUIRE(tx.ShouldRespondToNACK(t0 + 50ms));
  }
}

namespace
{
  class RecordingUDPHandle final : public llarp::UDPHandle
  {
    std::optional<llarp::SockAddr> m_Addr;

   public:
    struct SendCall
    {
      std::thread::id thread_id;
      std::vector<byte_t> first_pkt;
    };

    bool return_ok = true;
    std::vector<SendCall> calls;

    bool
    listen(const llarp::SockAddr& addr) override
    {
      m_Addr = addr;
      return true;
    }

    std::optional<llarp::SockAddr>
    LocalAddr() const override
    {
      return m_Addr;
    }

    llarp::runtime::Task<bool>
    send(const llarp::SockAddr&, std::span<const byte_t> buf) override
    {
      calls.push_back(SendCall{std::this_thread::get_id(), {buf.begin(), buf.end()}});
      co_return return_ok;
    }

    llarp::runtime::Task<bool>
    SendMMsg(const llarp::SockAddr&, std::span<const std::span<const byte_t>> bufs) override
    {
      std::vector<byte_t> first;
      if (not bufs.empty())
        first.assign(bufs.front().begin(), bufs.front().end());
      calls.push_back(SendCall{std::this_thread::get_id(), std::move(first)});
      co_return return_ok;
    }

    llarp::runtime::Task<std::vector<llarp::UDPPacket>>
    recv() override
    {
      co_return std::vector<llarp::UDPPacket>{};
    }

    void
    close() override
    {}
  };

  class DeferredTestEventLoop final : public llarp::EventLoop
  {
    std::thread::id m_LoopThread;
    std::shared_ptr<RecordingUDPHandle> m_UDP = std::make_shared<RecordingUDPHandle>();
    thread::Queue<std::coroutine_handle<>> m_Scheduled{64};

   public:
    explicit DeferredTestEventLoop(std::thread::id loop_thread) : m_LoopThread{loop_thread}
    {}

    std::shared_ptr<RecordingUDPHandle>
    udp() const
    {
      return m_UDP;
    }

    void
    flush_scheduled()
    {
      while (auto h = m_Scheduled.tryPopFront())
      {
        if (*h)
          h->resume();
      }
    }

    void
    run() override
    {}

    bool
    running() const override
    {
      return true;
    }

    llarp_time_t
    time_now() const override
    {
      return llarp::time_now_ms();
    }

    llarp::runtime::Task<void>
    schedule_soon() override
    {
      struct QueueAwaiter
      {
        thread::Queue<std::coroutine_handle<>>& q;

        bool
        await_ready() const noexcept
        {
          return false;
        }

        void
        await_suspend(std::coroutine_handle<> h) const
        {
          if (q.tryPushBack(std::move(h)) != thread::QueueReturn::Success)
            std::abort();
        }

        void
        await_resume() const noexcept
        {}
      };
      co_await QueueAwaiter{m_Scheduled};
    }

    llarp::runtime::Task<void>
    sleep(llarp_time_t, llarp::runtime::Actor&) override
    {
      co_return;
    }

    std::shared_ptr<EventLoopPoller>
    add_poller(int) override
    {
      return nullptr;
    }

    llarp::runtime::AsyncGenerator<net::IPPacket>
    add_network_interface(std::shared_ptr<vpn::NetworkInterface>) override
    {
      co_return;
    }

    std::shared_ptr<EventLoopTicker>
    make_ticker() override
    {
      return std::make_shared<NoopTicker>();
    }

    void
    stop() override
    {}

    std::shared_ptr<UDPHandle>
    make_udp() override
    {
      return m_UDP;
    }

    std::shared_ptr<EventLoopWakeup>
    make_waker() override
    {
      return std::make_shared<NoopWakeup>();
    }

    std::shared_ptr<EventLoopRepeater>
    make_repeater() override
    {
      return std::make_shared<NoopRepeater>();
    }

    bool
    inEventLoop() const override
    {
      return std::this_thread::get_id() == m_LoopThread;
    }

    void
    wakeup() override
    {}

    llarp::runtime::Task<void>
    schedule_work() override
    {
      co_return;
    }

    llarp::runtime::Task<void>
    schedule_slow_work() override
    {
      co_return;
    }

    size_t
    num_worker_threads() const override
    {
      return 1;
    }

    TCPConnectionPool&
    connection_pool() override
    {
      throw std::logic_error{"unused in test"};
    }
  };

  class CallbackUDPHandle final : public llarp::UDPHandle
  {
    std::optional<llarp::SockAddr> m_Addr;

   public:
    DirectRecvCallback_t direct_cb;

    bool
    listen(const llarp::SockAddr& addr) override
    {
      m_Addr = addr;
      return true;
    }

    std::optional<llarp::SockAddr>
    LocalAddr() const override
    {
      return m_Addr;
    }

    bool
    set_direct_recv_callback(DirectRecvCallback_t cb) override
    {
      direct_cb = std::move(cb);
      return true;
    }

    llarp::runtime::Task<bool>
    send(const llarp::SockAddr&, std::span<const byte_t>) override
    {
      co_return true;
    }

    llarp::runtime::Task<std::vector<llarp::UDPPacket>>
    recv() override
    {
      co_return std::vector<llarp::UDPPacket>{};
    }

    void
    close() override
    {}
  };

  class CallbackEventLoop final : public llarp::EventLoop
  {
    std::shared_ptr<CallbackUDPHandle> m_UDP = std::make_shared<CallbackUDPHandle>();

   public:
    std::shared_ptr<CallbackUDPHandle>
    udp() const
    {
      return m_UDP;
    }

    void
    run() override
    {}

    bool
    running() const override
    {
      return false;
    }

    llarp_time_t
    time_now() const override
    {
      return llarp::time_now_ms();
    }

    llarp::runtime::Task<void>
    schedule_soon() override
    {
      co_return;
    }

    llarp::runtime::Task<void>
    sleep(llarp_time_t, llarp::runtime::Actor&) override
    {
      co_return;
    }

    std::shared_ptr<EventLoopPoller>
    add_poller(int) override
    {
      return nullptr;
    }

    llarp::runtime::AsyncGenerator<net::IPPacket>
    add_network_interface(std::shared_ptr<vpn::NetworkInterface>) override
    {
      co_return;
    }

    std::shared_ptr<EventLoopTicker>
    make_ticker() override
    {
      return std::make_shared<NoopTicker>();
    }

    void
    stop() override
    {}

    std::shared_ptr<UDPHandle>
    make_udp() override
    {
      return m_UDP;
    }

    std::shared_ptr<EventLoopWakeup>
    make_waker() override
    {
      return std::make_shared<NoopWakeup>();
    }

    std::shared_ptr<EventLoopRepeater>
    make_repeater() override
    {
      return std::make_shared<NoopRepeater>();
    }

    bool
    inEventLoop() const override
    {
      return true;
    }

    void
    wakeup() override
    {}

    llarp::runtime::Task<void>
    schedule_work() override
    {
      co_return;
    }

    llarp::runtime::Task<void>
    schedule_slow_work() override
    {
      co_return;
    }

    size_t
    num_worker_threads() const override
    {
      return 1;
    }

    TCPConnectionPool&
    connection_pool() override
    {
      throw std::logic_error{"unused in test"};
    }
  };

  struct SigningLinkEventHandler final : ILinkEventHandler
  {
    const RouterContact& rc;
    const SecretKey& idKey;
    sodium::CryptoLibSodium& crypto;

    SigningLinkEventHandler(const RouterContact& r, const SecretKey& sk, sodium::CryptoLibSodium& c)
        : rc{r}, idKey{sk}, crypto{c}
    {}

    const RouterContact&
    GetOurRC() const override
    {
      return rc;
    }

    runtime::Task<bool>
    HandleLinkMessage(std::shared_ptr<ILinkSession>, std::span<const byte_t>) override
    {
      co_return true;
    }

    runtime::Task<bool>
    SignLinkBuffer(Signature& sig, std::span<const byte_t> buf) override
    {
      co_return crypto.sign(sig, idKey, buf);
    }

    runtime::Task<void>
    OnSessionEstablished(std::shared_ptr<ILinkSession>, bool) override
    {
      co_return;
    }

    runtime::Task<void>
    OnSessionRenegotiate(RouterContact, RouterContact) override
    {
      co_return;
    }

    runtime::Task<void>
    OnConnectionTimedOut(std::shared_ptr<ILinkSession>) override
    {
      co_return;
    }

    runtime::Task<void>
    OnSessionClosed(RouterID) override
    {
      co_return;
    }

    void
    OnPumpDone() override
    {}
  };

  class StubSession final : public ILinkSession
  {
    ILinkLayer* m_Parent;
    RouterContact m_RC;
    SockAddr m_Addr;
    bool m_Inbound;
    bool m_Established;
    bool m_TimedOut;

   public:
    StubSession(
        ILinkLayer* parent,
        RouterContact rc,
        SockAddr addr,
        bool inbound,
        bool established,
        bool timed_out = false)
        : m_Parent{parent}
        , m_RC{std::move(rc)}
        , m_Addr{addr}
        , m_Inbound{inbound}
        , m_Established{established}
        , m_TimedOut{timed_out}
    {}

    runtime::Task<void>
    Pump() override
    {
      co_return;
    }

    runtime::Task<void>
    Tick(llarp_time_t) override
    {
      co_return;
    }

    runtime::Task<DeliveryStatus>
    SendMessageBuffer(Message_t, uint16_t) override
    {
      co_return DeliveryStatus::eDeliverySuccess;
    }

    runtime::Task<void>
    Start() override
    {
      co_return;
    }

    runtime::Task<void>
    Close() override
    {
      co_return;
    }

    runtime::Task<bool>
    SendKeepAlive() override
    {
      co_return true;
    }

    bool
    IsEstablished() const override
    {
      return m_Established;
    }

    bool
    TimedOut(llarp_time_t) const override
    {
      return m_TimedOut;
    }

    PubKey
    GetPubKey() const override
    {
      return m_RC.pubkey;
    }

    bool
    IsInbound() const override
    {
      return m_Inbound;
    }

    const SockAddr&
    GetRemoteEndpoint() const override
    {
      return m_Addr;
    }

    RouterContact
    GetRemoteRC() const override
    {
      return m_RC;
    }

    size_t
    SendQueueBacklog() const override
    {
      return 0;
    }

    ILinkLayer*
    GetLinkLayer() const override
    {
      return m_Parent;
    }

    runtime::Task<bool>
    RenegotiateSession() override
    {
      co_return true;
    }

    bool
    ShouldPing() const override
    {
      return false;
    }

    SessionStats
    GetSessionStats() const override
    {
      return SessionStats{};
    }

    runtime::Task<void>
    HandlePlaintext() override
    {
      co_return;
    }
  };

  class TestLinkLayer final : public ILinkLayer
  {
    uint16_t m_Rank;

   public:
    TestLinkLayer(
        std::shared_ptr<KeyManager> km,
        EventLoop_ptr ev,
        ILinkEventHandler& events,
        runtime::Actor& worker,
        uint16_t rank = 1)
        : ILinkLayer{std::move(km), std::move(ev), events, worker}, m_Rank{rank}
    {}

    std::shared_ptr<ILinkSession>
    NewOutboundSession(const RouterContact&, const AddressInfo&) override
    {
      return nullptr;
    }

    runtime::Task<void>
    RunRecvLoop() override
    {
      co_return;
    }

    std::string_view
    Name() const override
    {
      return "test";
    }

    uint16_t
    Rank() const override
    {
      return m_Rank;
    }

    void
    AddAuthed(const RouterID& id, const SockAddr& addr, std::shared_ptr<ILinkSession> s)
    {
      m_AuthedAddrs.emplace(addr, id);
      m_AuthedLinks.emplace(id, std::move(s));
    }

    void
    AddPending(const SockAddr& addr, std::shared_ptr<ILinkSession> s)
    {
      m_Pending.emplace(addr, std::move(s));
    }

    void
    AddRecentlyClosed(const SockAddr& addr, llarp_time_t expires)
    {
      m_RecentlyClosed.emplace(addr, expires);
    }

    size_t
    PendingCount() const
    {
      return m_Pending.size();
    }

    bool
    HasAuthedAddr(const SockAddr& addr) const
    {
      return m_AuthedAddrs.find(addr) != m_AuthedAddrs.end();
    }

    std::optional<RouterID>
    AuthedAddrOwner(const SockAddr& addr) const
    {
      if (auto itr = m_AuthedAddrs.find(addr); itr != m_AuthedAddrs.end())
        return itr->second;
      return std::nullopt;
    }

    bool
    HasRecentlyClosed(const SockAddr& addr) const
    {
      return m_RecentlyClosed.find(addr) != m_RecentlyClosed.end();
    }

    void
    ClearAllAuthed()
    {
      m_AuthedAddrs.clear();
      m_AuthedLinks.clear();
    }
  };

  ILinkSession::Packet_t
  EncryptSessionPacket(
      sodium::CryptoLibSodium& crypto,
      const SharedSecret& key,
      ILinkSession::Packet_t pkt,
      bool fresh_nonce = true)
  {
    if (fresh_nonce)
      crypto.randbytes(pkt.data() + HMACSIZE, TUNNONCESIZE);
    TunnelNonce n{};
    std::ranges::copy(std::span{pkt.data() + HMACSIZE, n.size()}, n.begin());
    auto body = std::span<byte_t>{pkt}.subspan(PacketOverhead);
    REQUIRE(crypto.xchacha20(body, key, n));
    auto macbuf = std::span<const byte_t>{pkt.data() + HMACSIZE, pkt.size() - HMACSIZE};
    REQUIRE(crypto.hmac(pkt.data(), macbuf, key));
    return pkt;
  }

  ILinkSession::Packet_t
  MakeRawIntroPayload(
      sodium::CryptoLibSodium& crypto, const SecretKey& clientIdentSK, const PubKey& clientEncPK)
  {
    static constexpr size_t IntroSize =
        PubKey::SIZE + PubKey::SIZE + TUNNONCESIZE + Signature::SIZE;
    ILinkSession::Packet_t pkt(IntroSize + PacketOverhead);
    TunnelNonce n;
    Randomize(n);
    const PubKey clientIdentPK = clientIdentSK.toPublic();
    auto* ptr = pkt.data() + PacketOverhead;
    std::ranges::copy(clientIdentPK, ptr);
    ptr += PubKey::SIZE;
    std::ranges::copy(clientEncPK, ptr);
    ptr += PubKey::SIZE;
    std::ranges::copy(n, ptr);
    ptr += TUNNONCESIZE;
    Signature z;
    const std::span<const byte_t> signbuf(pkt.data() + PacketOverhead, IntroSize - Signature::SIZE);
    REQUIRE(crypto.sign(z, clientIdentSK, signbuf));
    std::ranges::copy(z, ptr);
    return pkt;
  }

  ILinkSession::Packet_t
  WrapIntroWirePacket(
      sodium::CryptoLibSodium& crypto,
      const PubKey& serverIdentPK,
      const ILinkSession::Packet_t& plainIntro)
  {
    ShortHash h{};
    REQUIRE(crypto.shorthash(h, std::span<const byte_t>{serverIdentPK}));
    SharedSecret key{h.data()};
    return EncryptSessionPacket(crypto, key, plainIntro, true);
  }

  LinkIntroMessage
  MakeSignedLIM(sodium::CryptoLibSodium& crypto, const SecretKey& idKey, const PubKey& encKey)
  {
    RouterContact rc;
    rc.enckey = encKey;
    REQUIRE(rc.Sign(idKey));

    SigningLinkEventHandler signer{rc, idKey, crypto};
    LinkIntroMessage lim;
    lim.rc = rc;
    lim.P = 60000;
    Randomize(lim.N);
    runtime::Actor signActor;
    signActor.start("lim-sign");
    REQUIRE(llarp::test::run_on(signActor, lim.Sign(signer)));
    signActor.stop();
    return lim;
  }
}  // namespace

TEST_CASE(
    "IWP deferred TX preserves FIFO order on event loop and gates stats on SendMMsg result",
    "[iwp][h7]")
{
  sodium::CryptoLibSodium crypto;
  CryptoManager cryptoManager{&crypto};
  auto loop = std::make_shared<DeferredTestEventLoop>(std::this_thread::get_id());
  auto router = std::make_unique<mocks::HasherRouter>(loop, nullptr);

  auto keyManager = std::make_shared<KeyManager>();
  crypto.identity_keygen(keyManager->identityKey);
  crypto.encryption_keygen(keyManager->encryptionKey);
  crypto.encryption_keygen(keyManager->transportKey);
  RouterContact localRC;
  localRC.pubkey = keyManager->identityKey.toPublic();
  localRC.enckey = keyManager->encryptionKey.toPublic();
  RouterContact remoteRC;
  SecretKey remoteId;
  SecretKey remoteEnc;
  crypto.identity_keygen(remoteId);
  crypto.encryption_keygen(remoteEnc);
  remoteRC.pubkey = remoteId.toPublic();
  remoteRC.enckey = remoteEnc.toPublic();
  AddressInfo remoteAI;
  remoteAI.fromSockAddr(SockAddr{10, 0, 0, 2, huint16_t{1090}});
  remoteAI.dialect = "iwp";
  remoteAI.pubkey = remoteEnc.toPublic();
  remoteAI.rank = 2;

  SigningLinkEventHandler events{localRC, keyManager->identityKey, crypto};
  runtime::Actor workerActor;
  auto linkLayer = std::make_shared<iwp::LinkLayer>(keyManager, loop, events, workerActor, false);
  linkLayer->Bind(router.get(), SockAddr{10, 0, 0, 1, huint16_t{1090}});
  auto session = std::make_shared<iwp::Session>(linkLayer.get(), remoteRC, remoteAI);

  std::vector<ILinkSession::Packet_t> batchA{ILinkSession::Packet_t(12, byte_t{0xA1})};
  std::vector<ILinkSession::Packet_t> batchB{ILinkSession::Packet_t(20, byte_t{0xB2})};

  // Enqueue from a non-loop thread to prove SendMMsg does not run synchronously on EncryptWorker.
  std::thread producer([&] {
    SessionTestPeer::EnqueueDeferredTX(session, loop, batchA);
    SessionTestPeer::EnqueueDeferredTX(session, loop, batchB);
  });
  producer.join();

  REQUIRE(loop->udp()->calls.empty());
  REQUIRE(SessionTestPeer::DeferredUDPCount(*session) == 2);

  loop->flush_scheduled();
  REQUIRE(SessionTestPeer::DeferredUDPCount(*session) == 0);
  REQUIRE(loop->udp()->calls.size() == 2);
  REQUIRE(loop->udp()->calls[0].thread_id == std::this_thread::get_id());
  REQUIRE(loop->udp()->calls[1].thread_id == std::this_thread::get_id());
  REQUIRE(loop->udp()->calls[0].first_pkt.front() == byte_t{0xA1});
  REQUIRE(loop->udp()->calls[1].first_pkt.front() == byte_t{0xB2});
  REQUIRE(SessionTestPeer::TXRateAccum(*session) == 32);

  // Failing SendMMsg must not update m_LastTX or m_TXRate and must count 1 dropped TX batch.
  loop->udp()->return_ok = false;
  SessionTestPeer::SetLastTX(*session, 123);
  std::vector<ILinkSession::Packet_t> batchC{
      ILinkSession::Packet_t(8, byte_t{0xC3}), ILinkSession::Packet_t(10, byte_t{0xC4})};
  SessionTestPeer::EnqueueDeferredTX(session, loop, batchC);
  loop->flush_scheduled();

  REQUIRE(SessionTestPeer::DeferredUDPCount(*session) == 0);
  REQUIRE(SessionTestPeer::TXRateAccum(*session) == 32);
  REQUIRE(SessionTestPeer::LastTX(*session) == 123);
  REQUIRE(session->GetSessionStats().totalDroppedTX == 1);
  REQUIRE(session->GetSessionStats().totalDroppedTXPackets == 2);
  REQUIRE(SessionTestPeer::IsBackpressured(*session));
}

TEST_CASE(
    "IWP Session::HandleRenegLIM enforces Ready state and matching identity pubkey", "[iwp][h16]")
{
  IWPSessionTestFixture f;
  f.workerActor.start("h16-worker");
  auto& linkActor = f.linkLayer->actor();

  int renegCalls = 0;
  f.linkEvents.onReneg = [&](RouterContact, RouterContact) { ++renegCalls; };

  SecretKey peerId;
  SecretKey peerEnc;
  f.crypto.identity_keygen(peerId);
  f.crypto.encryption_keygen(peerEnc);
  const auto validPeerLIM = MakeSignedLIM(f.crypto, peerId, peerEnc.toPublic());

  SecretKey imposterId;
  SecretKey imposterEnc;
  f.crypto.identity_keygen(imposterId);
  f.crypto.encryption_keygen(imposterEnc);
  const auto imposterLIM = MakeSignedLIM(f.crypto, imposterId, imposterEnc.toPublic());

  AddressInfo ai = f.remoteAI;
  auto peerSession = std::make_shared<iwp::Session>(f.linkLayer.get(), validPeerLIM.rc, ai);

  SECTION("ignores renegotiation when not in Ready state")
  {
    llarp::test::run_fn(linkActor, [&] { SessionTestPeer::SetStateLinkIntro(*peerSession); });
    llarp::test::run_on(linkActor, SessionTestPeer::HandleRenegLIM(*peerSession, validPeerLIM));
    REQUIRE(renegCalls == 0);
  }

  SECTION("closes session and ignores renegotiation on pubkey mismatch")
  {
    llarp::test::run_fn(linkActor, [&] { SessionTestPeer::SetStateReady(*peerSession); });
    llarp::test::run_on(linkActor, SessionTestPeer::HandleRenegLIM(*peerSession, imposterLIM));
    REQUIRE(renegCalls == 0);
    REQUIRE(peerSession->TimedOut(f.linkLayer->Now()));
  }

  SECTION("accepts valid renegotiation with matching pubkey while Ready")
  {
    llarp::test::run_fn(linkActor, [&] { SessionTestPeer::SetStateReady(*peerSession); });
    llarp::test::run_on(linkActor, SessionTestPeer::HandleRenegLIM(*peerSession, validPeerLIM));
    REQUIRE(renegCalls == 1);
    REQUIRE(peerSession->IsReady());
    REQUIRE_FALSE(peerSession->TimedOut(f.linkLayer->Now()));
  }

  f.workerActor.stop();
}

TEST_CASE("IWP rejects replayed session packets and replayed intro packets", "[iwp][h17]")
{
  SECTION("DecryptMessageInPlace rejects duplicate encrypted packets but accepts fresh nonces")
  {
    IWPSessionTestFixture f;
    auto raw = CreatePacket(Command::ePING, 0, 0, 0);
    const auto enc =
        EncryptSessionPacket(f.crypto, SessionTestPeer::SessionKey(*f.session), raw, false);
    auto copy1 = enc;
    auto copy2 = enc;
    REQUIRE(SessionTestPeer::Decrypt(*f.session, copy1) == iwp::Session::DecryptResult::Ok);
    REQUIRE(SessionTestPeer::Decrypt(*f.session, copy2) == iwp::Session::DecryptResult::Replay);

    auto corrupted = enc;
    corrupted[0] ^= byte_t{0x01};
    REQUIRE(SessionTestPeer::Decrypt(*f.session, corrupted) == iwp::Session::DecryptResult::Failed);

    auto fresh = EncryptSessionPacket(f.crypto, SessionTestPeer::SessionKey(*f.session), raw, true);
    REQUIRE(SessionTestPeer::Decrypt(*f.session, fresh) == iwp::Session::DecryptResult::Ok);
  }

  SECTION(
      "LinkLayer rejects replayed valid intro packets even from a new source or re-wrapped "
      "envelope")
  {
    sodium::CryptoLibSodium crypto;
    CryptoManager cryptoManager{&crypto};
    auto loop = std::make_shared<TestEventLoop>();
    auto router = std::make_unique<mocks::HasherRouter>(loop, nullptr);
    auto keyManager = std::make_shared<KeyManager>();
    crypto.identity_keygen(keyManager->identityKey);
    crypto.encryption_keygen(keyManager->encryptionKey);
    crypto.encryption_keygen(keyManager->transportKey);
    RouterContact serverRC;
    serverRC.pubkey = keyManager->identityKey.toPublic();
    serverRC.enckey = keyManager->encryptionKey.toPublic();
    SigningLinkEventHandler events{serverRC, keyManager->identityKey, crypto};
    runtime::Actor workerActor;
    workerActor.start("h17-worker");
    auto inbound = std::make_shared<iwp::LinkLayer>(keyManager, loop, events, workerActor, true);
    inbound->Bind(router.get(), SockAddr{10, 0, 0, 1, huint16_t{1090}});
    inbound->actor().start("h17-inbound");

    SecretKey clientId;
    SecretKey clientEnc;
    crypto.identity_keygen(clientId);
    crypto.encryption_keygen(clientEnc);
    const auto introBody = MakeRawIntroPayload(crypto, clientId, clientEnc.toPublic());

    // Invalid-signature intro must fail and must not poison replay filter.
    auto badSig = introBody;
    badSig.back() ^= byte_t{0xFF};
    auto badSession =
        std::make_shared<iwp::Session>(inbound.get(), SockAddr{10, 0, 0, 10, huint16_t{2000}});
    REQUIRE_FALSE(
        llarp::test::run_on(
            inbound->actor(), SessionTestPeer::HandleGotIntro(*badSession, badSig)));

    auto s1 =
        std::make_shared<iwp::Session>(inbound.get(), SockAddr{10, 0, 0, 11, huint16_t{2001}});
    REQUIRE(llarp::test::run_on(inbound->actor(), SessionTestPeer::HandleGotIntro(*s1, introBody)));

    // Exact replay from the same source IP (even on a different port) must be rejected.
    auto s2 =
        std::make_shared<iwp::Session>(inbound.get(), SockAddr{10, 0, 0, 11, huint16_t{2002}});
    REQUIRE_FALSE(
        llarp::test::run_on(inbound->actor(), SessionTestPeer::HandleGotIntro(*s2, introBody)));

    // Re-wrapped envelope with a fresh outer nonce/HMAC from the same IP must still be rejected.
    auto rewrapped = WrapIntroWirePacket(crypto, serverRC.pubkey, introBody);
    auto s3 =
        std::make_shared<iwp::Session>(inbound.get(), SockAddr{10, 0, 0, 11, huint16_t{2003}});
    REQUIRE(llarp::test::run_on(inbound->actor(), s3->Recv_LL(std::move(rewrapped))) == false);

    // Brand-new intro with a fresh inner nonce must succeed.
    auto freshIntro = MakeRawIntroPayload(crypto, clientId, clientEnc.toPublic());
    auto s4 =
        std::make_shared<iwp::Session>(inbound.get(), SockAddr{10, 0, 0, 14, huint16_t{2004}});
    REQUIRE(
        llarp::test::run_on(inbound->actor(), SessionTestPeer::HandleGotIntro(*s4, freshIntro)));

    inbound->actor().stop();
    workerActor.stop();
  }
}

TEST_CASE("IWP accounts queue overflow drops and recovers WakeupPlaintext overflow", "[iwp][m1]")
{
  IWPSessionTestFixture f;
  auto& linkActor = f.linkLayer->actor();

  SECTION("EncryptWorker and DecryptWorker Enqueue account overflow drops")
  {
    EncryptWorker enc;
    SessionTestPeer::PrepareSingleSlotEncryptShard(enc);
    std::vector<EncryptWorker::Packet_t> txPkts(3, EncryptWorker::Packet_t(16, byte_t{0x01}));
    enc.Enqueue(f.session, SessionTestPeer::SessionKey(*f.session), std::move(txPkts));
    const auto stTX = f.session->GetSessionStats();
    REQUIRE(stTX.totalDroppedTX == 1);
    REQUIRE(stTX.totalDroppedTXPackets == 3);
    REQUIRE(SessionTestPeer::IsBackpressured(*f.session));
    SessionTestPeer::ResetEncryptShards(enc);

    DecryptWorker dec;
    SessionTestPeer::PrepareSingleSlotDecryptShard(dec);
    std::vector<DecryptWorker::Packet_t> rxPkts(3, DecryptWorker::Packet_t(16, byte_t{0x02}));
    dec.Enqueue(f.session, std::move(rxPkts));
    const auto stRX = f.session->GetSessionStats();
    REQUIRE(stRX.totalDroppedRX == 1);
    REQUIRE(stRX.totalDroppedRXPackets == 3);
    SessionTestPeer::ResetDecryptShards(dec);
  }

  SECTION("HandlePlaintext accounts drops and evictions when reorder queue is full")
  {
    const size_t cap = SessionTestPeer::PlaintextRecvCapacity(*f.session);
    llarp::test::run_on(
        linkActor, [](std::shared_ptr<iwp::Session> s, size_t queueCap) -> runtime::Task<void> {
          // Fill m_PlaintextQueue directly to capacity and inject one lower seq (evicts newest)
          // and one higher seq (dropped) without yielding to WakeupPlaintext in between.
          SessionTestPeer::FillPlaintextQueue(*s, queueCap);
          REQUIRE(SessionTestPeer::PushPlaintextRecv(*s, 2, CreatePacket(Command::ePING, 0, 0, 0)));
          REQUIRE(
              SessionTestPeer::PushPlaintextRecv(
                  *s, queueCap * 10, CreatePacket(Command::ePING, 0, 0, 0)));
          co_await s->HandlePlaintext();
        }(f.session, cap));
    REQUIRE(f.session->GetSessionStats().totalDroppedRX == 2);
    REQUIRE(f.session->GetSessionStats().totalDroppedRXPackets == 2);
  }

  SECTION("WakeupPlaintext overflow scans pending sessions instead of stranding plaintext")
  {
    LinkLayerTestPeer::FillPlaintextReady(*f.linkLayer);
    llarp::test::run_fn(linkActor, [&] {
      LinkLayerTestPeer::AddPending(*f.linkLayer, f.session->GetRemoteEndpoint(), f.session);
      REQUIRE(
          SessionTestPeer::PushPlaintextRecv(*f.session, 1, CreatePacket(Command::ePING, 0, 0, 0)));
    });
    f.linkLayer->WakeupPlaintext(f.session);
    // Wait twice so the deferred RunScheduledWakeup finishes draining m_PlaintextReady and scans.
    llarp::test::wait_idle(linkActor);
    llarp::test::wait_idle(linkActor);
    REQUIRE_FALSE(LinkLayerTestPeer::PlaintextOverflow(*f.linkLayer));
    REQUIRE_FALSE(f.session->HasPendingPlaintext());
  }
}

TEST_CASE("LR_StatusMessage::QueueSendMessage guards stopped hop actor", "[messages][m2]")
{
  runtime::Actor hopActor;
  hopActor.start("hop-m2");
  hopActor.stop();
  auto hop = std::make_shared<path::TransitHop>(hopActor);
  auto msg = std::make_shared<LR_StatusMessage>();

  // With hopActor stopped, QueueSendMessage must fail inside hopActor.invoke(...)
  // without touching the null router pointer. (Actor::SafeScheduleAwaiter::await_resume() returning
  // false is only reachable if the actor stops in flight or during Actor::stop() drain.)
  auto task = LR_StatusMessage::QueueSendMessage(nullptr, RouterID{}, msg, hop);
  REQUIRE(task.handle());
  task.handle().resume();
  REQUIRE(task.handle().done());
  REQUIRE_THROWS_AS(task.handle().promise().rethrow_if_needed(), runtime::ActorNotRunning);
}

TEST_CASE(
    "ILinkLayer pending timeout and mismatched UnmapAddr do not clobber authed addr", "[link][m3]")
{
  sodium::CryptoLibSodium crypto;
  CryptoManager cryptoManager{&crypto};
  auto loop = std::make_shared<TestEventLoop>();
  auto router = std::make_unique<mocks::HasherRouter>(loop, nullptr);
  auto km = std::make_shared<KeyManager>();
  crypto.identity_keygen(km->identityKey);
  crypto.encryption_keygen(km->encryptionKey);
  crypto.encryption_keygen(km->transportKey);
  RouterContact localRC;
  localRC.pubkey = km->identityKey.toPublic();
  localRC.enckey = km->encryptionKey.toPublic();
  SigningLinkEventHandler events{localRC, km->identityKey, crypto};
  runtime::Actor worker;
  auto link = std::make_shared<TestLinkLayer>(km, loop, events, worker);
  link->Bind(router.get(), SockAddr{10, 0, 0, 1, huint16_t{1090}});
  link->actor().start("link-m3");

  SecretKey skA, skB;
  crypto.identity_keygen(skA);
  crypto.identity_keygen(skB);
  RouterContact rcA, rcB;
  rcA.pubkey = skA.toPublic();
  rcB.pubkey = skB.toPublic();
  const RouterID idA{rcA.pubkey};
  const RouterID idB{rcB.pubkey};
  const SockAddr addr{10, 0, 0, 2, huint16_t{1090}};

  auto authed = std::make_shared<StubSession>(link.get(), rcA, addr, true, true, false);
  auto pendingTimedOut = std::make_shared<StubSession>(link.get(), rcB, addr, true, false, true);
  link->AddAuthed(idA, addr, authed);
  link->AddPending(addr, pendingTimedOut);

  llarp::test::run_on(link->actor(), link->Pump());
  llarp::test::run_fn(link->actor(), [&] {
    REQUIRE(link->PendingCount() == 0);
    REQUIRE(link->AuthedAddrOwner(addr) == idA);

    link->UnmapAddr(addr, idB);
    REQUIRE(link->AuthedAddrOwner(addr) == idA);

    link->UnmapAddr(addr, idA);
    REQUIRE_FALSE(link->HasAuthedAddr(addr));
  });

  link->actor().stop();
}

TEST_CASE("ILinkLayer::Tick decays only expired m_RecentlyClosed entries", "[link]")
{
  sodium::CryptoLibSodium crypto;
  CryptoManager cryptoManager{&crypto};
  auto loop = std::make_shared<TestEventLoop>();
  auto router = std::make_unique<mocks::HasherRouter>(loop, nullptr);
  auto km = std::make_shared<KeyManager>();
  crypto.identity_keygen(km->identityKey);
  crypto.encryption_keygen(km->encryptionKey);
  crypto.encryption_keygen(km->transportKey);
  RouterContact localRC;
  localRC.pubkey = km->identityKey.toPublic();
  localRC.enckey = km->encryptionKey.toPublic();
  SigningLinkEventHandler events{localRC, km->identityKey, crypto};
  runtime::Actor worker;
  auto link = std::make_shared<TestLinkLayer>(km, loop, events, worker);
  link->Bind(router.get(), SockAddr{10, 0, 0, 1, huint16_t{1090}});
  link->actor().start("link-recently-closed");

  const auto now = time_now_ms();
  const SockAddr expiredAddr{10, 0, 0, 2, huint16_t{1090}};
  const SockAddr activeAddr{10, 0, 0, 3, huint16_t{1090}};
  link->AddRecentlyClosed(expiredAddr, now - 1ms);
  link->AddRecentlyClosed(activeAddr, now + 500ms);

  llarp::test::run_on(link->actor(), link->Tick(now));
  REQUIRE_FALSE(link->HasRecentlyClosed(expiredAddr));
  REQUIRE(link->HasRecentlyClosed(activeAddr));

  llarp::test::run_on(link->actor(), link->Tick(now + 500ms));
  REQUIRE_FALSE(link->HasRecentlyClosed(activeAddr));

  link->actor().stop();
}

TEST_CASE(
    "IWP Session::HandleACKS guards zero digest, bounds first-ACK resend, and counts retransmits",
    "[iwp]")
{
  IWPSessionTestFixture f;
  auto& linkActor = f.linkLayer->actor();
  const auto now = f.linkLayer->Now();

  auto makeAck = [](uint64_t txid, byte_t mask) {
    auto ack = CreatePacket(Command::eACKS, 9, 0, 0);
    llarp::write_host_as_big(txid, ack.data() + CommandOverhead + PacketOverhead);
    ack[PacketOverhead + 10] = mask;
    return ack;
  };

  SECTION("does not resend when message digest is zero")
  {
    OutboundMessage msg{
        42, ILinkSession::Message_t(FragmentSize * 3, byte_t{0x11}), now, nullptr, 0};
    llarp::test::run_fn(
        linkActor, [&] { SessionTestPeer::PutTXMessage(*f.session, 42, std::move(msg)); });
    llarp::test::run_on(
        linkActor, SessionTestPeer::HandleACKS(*f.session, makeAck(42, byte_t{0b0000'0101})));
    REQUIRE(SessionTestPeer::TakeAllBulkPackets(*f.session).empty());
    REQUIRE(f.session->GetSessionStats().totalRetransmitsTX == 0);
  }

  SECTION("first ACK with no gap does not resend in-flight fragments or reset m_LastFlush")
  {
    OutboundMessage msg{
        43, ILinkSession::Message_t(FragmentSize * 4, byte_t{0x22}), now, nullptr, 0};
    msg.m_Digest[0] = byte_t{0x01};
    llarp::test::run_fn(
        linkActor, [&] { SessionTestPeer::PutTXMessage(*f.session, 43, std::move(msg)); });
    llarp::test::run_on(
        linkActor, SessionTestPeer::HandleACKS(*f.session, makeAck(43, byte_t{0b0000'0001})));
    REQUIRE(SessionTestPeer::TakeAllBulkPackets(*f.session).empty());
    REQUIRE(f.session->GetSessionStats().totalRetransmitsTX == 0);
    REQUIRE(SessionTestPeer::TXLastFlush(*f.session, 43) == now);
  }

  SECTION("first ACK with gap resends only missing fragments below highest ACKed index")
  {
    OutboundMessage msg{
        44, ILinkSession::Message_t(FragmentSize * 4, byte_t{0x33}), now, nullptr, 0};
    msg.m_Digest[0] = byte_t{0x01};
    llarp::test::run_fn(
        linkActor, [&] { SessionTestPeer::PutTXMessage(*f.session, 44, std::move(msg)); });
    llarp::test::run_on(
        linkActor, SessionTestPeer::HandleACKS(*f.session, makeAck(44, byte_t{0b0000'0101})));
    const auto pkts = SessionTestPeer::TakeAllBulkPackets(*f.session);
    REQUIRE(pkts.size() == 1);
    const auto idx = llarp::load_big_to_host<uint16_t>(pkts[0].data() + 2 + PacketOverhead);
    REQUIRE(idx == FragmentSize);
    REQUIRE(f.session->GetSessionStats().totalRetransmitsTX == 1);
  }
}

TEST_CASE("LinkManager::LookupSession matches SessionIsClient precedence", "[link]")
{
  sodium::CryptoLibSodium crypto;
  CryptoManager cryptoManager{&crypto};
  auto loop = std::make_shared<TestEventLoop>();
  auto router = std::make_unique<mocks::HasherRouter>(loop, nullptr);
  auto km = std::make_shared<KeyManager>();
  crypto.identity_keygen(km->identityKey);
  crypto.encryption_keygen(km->encryptionKey);
  crypto.encryption_keygen(km->transportKey);
  RouterContact localRC;
  localRC.pubkey = km->identityKey.toPublic();
  localRC.enckey = km->encryptionKey.toPublic();
  SigningLinkEventHandler events{localRC, km->identityKey, crypto};
  runtime::Actor worker;

  auto outbound = std::make_shared<TestLinkLayer>(km, loop, events, worker, 1);
  auto inbound = std::make_shared<TestLinkLayer>(km, loop, events, worker, 2);
  outbound->Bind(router.get(), SockAddr{10, 0, 0, 1, huint16_t{1090}});
  inbound->Bind(router.get(), SockAddr{10, 0, 0, 1, huint16_t{1091}});
  outbound->actor().start("lm-out");
  inbound->actor().start("lm-in");

  LinkManager lm;
  lm.Init(nullptr);
  lm.AddLink(outbound, false);
  lm.AddLink(inbound, true);

  SecretKey peerSk;
  crypto.identity_keygen(peerSk);
  const RouterID peerId{peerSk.toPublic()};
  const SockAddr addr{10, 0, 0, 2, huint16_t{1090}};

  RouterContact relayRC;
  relayRC.pubkey = peerSk.toPublic();
  AddressInfo ai;
  ai.fromSockAddr(addr);
  ai.dialect = "test";
  relayRC.addrs.push_back(ai);

  RouterContact clientRC;
  clientRC.pubkey = peerSk.toPublic();

  outbound->AddAuthed(
      peerId, addr, std::make_shared<StubSession>(outbound.get(), relayRC, addr, false, true));
  inbound->AddAuthed(
      peerId, addr, std::make_shared<StubSession>(inbound.get(), clientRC, addr, true, true));

  REQUIRE(llarp::test::run_on(worker, lm.SessionIsClient(peerId)) == std::optional<bool>{true});
  const auto both = llarp::test::run_on(worker, lm.LookupSession(peerId));
  REQUIRE(both.is_client == std::optional<bool>{true});
  REQUIRE(both.sessions.size() == 2);

  inbound->ClearAllAuthed();
  REQUIRE(llarp::test::run_on(worker, lm.SessionIsClient(peerId)) == std::optional<bool>{false});
  REQUIRE(
      llarp::test::run_on(worker, lm.LookupSession(peerId)).is_client
      == std::optional<bool>{false});

  outbound->ClearAllAuthed();
  REQUIRE_FALSE(llarp::test::run_on(worker, lm.SessionIsClient(peerId)).has_value());
  REQUIRE_FALSE(llarp::test::run_on(worker, lm.LookupSession(peerId)).is_client.has_value());

  outbound->actor().stop();
  inbound->actor().stop();
  worker.stop();
}

TEST_CASE("IWP workers clear shards on Stop and restart cleanly", "[iwp]")
{
  EncryptWorker enc;
  enc.Start(2);
  REQUIRE(SessionTestPeer::EncryptShardCount(enc) == 2);
  REQUIRE(SessionTestPeer::EncryptNumShards(enc) == 2);
  enc.Stop();
  REQUIRE(SessionTestPeer::EncryptShardCount(enc) == 0);
  REQUIRE(SessionTestPeer::EncryptNumShards(enc) == 0);
  enc.Start(2);
  REQUIRE(SessionTestPeer::EncryptShardCount(enc) == 2);
  REQUIRE(SessionTestPeer::EncryptNumShards(enc) == 2);
  enc.Stop();

  DecryptWorker dec;
  dec.Start(2);
  REQUIRE(SessionTestPeer::DecryptShardCount(dec) == 2);
  REQUIRE(SessionTestPeer::DecryptNumShards(dec) == 2);
  dec.Stop();
  REQUIRE(SessionTestPeer::DecryptShardCount(dec) == 0);
  REQUIRE(SessionTestPeer::DecryptNumShards(dec) == 0);
  dec.Start(2);
  REQUIRE(SessionTestPeer::DecryptShardCount(dec) == 2);
  REQUIRE(SessionTestPeer::DecryptNumShards(dec) == 2);
  dec.Stop();
}

TEST_CASE("IWP LinkLayer::RunRecvLoop clears cached session after failed handshake packet", "[iwp]")
{
  sodium::CryptoLibSodium crypto;
  CryptoManager cryptoManager{&crypto};
  auto loop = std::make_shared<CallbackEventLoop>();
  auto router = std::make_unique<mocks::HasherRouter>(loop, nullptr);
  auto km = std::make_shared<KeyManager>();
  crypto.identity_keygen(km->identityKey);
  crypto.encryption_keygen(km->encryptionKey);
  crypto.encryption_keygen(km->transportKey);
  RouterContact serverRC;
  serverRC.pubkey = km->identityKey.toPublic();
  serverRC.enckey = km->encryptionKey.toPublic();
  SigningLinkEventHandler events{serverRC, km->identityKey, crypto};
  runtime::Actor worker;
  worker.start("recvloop-worker");

  auto inbound = std::make_shared<iwp::LinkLayer>(km, loop, events, worker, true);
  inbound->Bind(router.get(), SockAddr{10, 0, 0, 1, huint16_t{1090}});
  REQUIRE(loop->udp()->direct_cb != nullptr);

  const SockAddr from{10, 0, 0, 5, huint16_t{2090}};
  auto oldSession = std::make_shared<iwp::Session>(inbound.get(), from);
  LinkLayerTestPeer::AddPending(*inbound, from, oldSession);

  SecretKey clientId, clientEnc;
  crypto.identity_keygen(clientId);
  crypto.encryption_keygen(clientEnc);
  auto badIntro = ILinkSession::Packet_t(
      PubKey::SIZE + PubKey::SIZE + TUNNONCESIZE + Signature::SIZE + PacketOverhead, byte_t{0});
  auto validIntro = WrapIntroWirePacket(
      crypto, serverRC.pubkey, MakeRawIntroPayload(crypto, clientId, clientEnc.toPublic()));

  auto& linkActor = inbound->actor();
  linkActor.start("recvloop-test");
  linkActor.dispatch([inbound] { return inbound->RunRecvLoop(); });
  llarp::test::wait_idle(linkActor);

  ILinkLayer::RecvBatch_t batch;
  batch.emplace_back(from, std::move(badIntro));
  batch.emplace_back(from, std::move(validIntro));
  loop->udp()->direct_cb(std::move(batch));
  const auto deadline = std::chrono::steady_clock::now() + 2s;
  while (std::chrono::steady_clock::now() < deadline)
  {
    llarp::test::wait_idle(linkActor);
    llarp::test::wait_idle(worker);
    llarp::test::wait_idle(linkActor);
    const auto cur = llarp::test::run_fn(
        linkActor, [&] { return LinkLayerTestPeer::GetPending(*inbound, from); });
    if (cur != nullptr and cur != oldSession)
      break;
    std::this_thread::sleep_for(1ms);
  }

  const auto current =
      llarp::test::run_fn(linkActor, [&] { return LinkLayerTestPeer::GetPending(*inbound, from); });
  REQUIRE(current != nullptr);
  REQUIRE(current != oldSession);
  llarp::test::run_fn(linkActor, [&] { inbound->Stop(); });
  linkActor.stop();
  worker.stop();
}

TEST_CASE("IWP InboundMessage::HandleData rejects misaligned fragment offsets", "[iwp]")
{
  const auto t0 = time_now_ms();
  InboundMessage rx{9, static_cast<uint16_t>(FragmentSize * 2), ShortHash{}, t0};
  std::vector<byte_t> payload(FragmentSize, byte_t{0x5A});

  rx.HandleData(1, std::span<const byte_t>{payload.data(), 16}, t0 + 10ms);
  REQUIRE(rx.m_Acks.none());
  REQUIRE(rx.m_LastActiveAt == t0);
  REQUIRE(std::ranges::all_of(rx.m_Data, [](byte_t b) { return b == byte_t{0}; }));

  rx.HandleData(static_cast<uint16_t>(FragmentSize), payload, t0 + 20ms);
  REQUIRE(rx.m_Acks.test(1));
  REQUIRE_FALSE(rx.m_Acks.test(0));
  REQUIRE(rx.m_LastActiveAt == t0 + 20ms);
}

TEST_CASE("IWP intro replay uses fixed multi-bucket filter keyed to IP + intro", "[iwp]")
{
  IWPSessionTestFixture f;
  auto& link = *f.linkLayer;
  const auto t0 = 1000s;

  auto makeIntro = [](uint64_t id) {
    constexpr size_t introSize = PubKey::SIZE * 2 + TUNNONCESIZE + Signature::SIZE;
    std::vector<byte_t> body(introSize, byte_t{0});
    llarp::write_host_as_big(id, body.data());
    return body;
  };

  const SockAddr victimPort1{"10.0.0.2", huint16_t{1090}};
  const SockAddr victimPort2{"10.0.0.2", huint16_t{2090}};
  const auto victimBucket = LinkLayerTestPeer::IntroReplayBucketIndex(link, victimPort1);
  // Same IP with a different UDP source port always maps to the same bucket.
  REQUIRE(LinkLayerTestPeer::IntroReplayBucketIndex(link, victimPort2) == victimBucket);

  // Pick a distinct IP that lands in a different bucket.
  SockAddr otherIP{"10.1.0.1", huint16_t{1090}};
  for (uint8_t last = 1; last < 255; ++last)
  {
    SockAddr cand{10, 1, 0, last, huint16_t{1090}};
    if (LinkLayerTestPeer::IntroReplayBucketIndex(link, cand) != victimBucket)
    {
      otherIP = cand;
      break;
    }
  }
  REQUIRE(LinkLayerTestPeer::IntroReplayBucketIndex(link, otherIP) != victimBucket);

  // Empty, short, and oversized intro bodies fail closed.
  REQUIRE(link.IsIntroReplayed(victimPort1, std::span<const byte_t>{}, t0));
  REQUIRE_FALSE(link.RecordIntro(victimPort1, std::span<const byte_t>{}, t0));
  const auto victimIntro = makeIntro(1);
  const auto shortIntro = std::span<const byte_t>{victimIntro}.first(victimIntro.size() - 1);
  REQUIRE(link.IsIntroReplayed(victimPort1, shortIntro, t0));
  REQUIRE_FALSE(link.RecordIntro(victimPort1, shortIntro, t0));
  auto bigIntro = victimIntro;
  bigIntro.push_back(byte_t{0});
  REQUIRE(link.IsIntroReplayed(victimPort1, bigIntro, t0));
  REQUIRE_FALSE(link.RecordIntro(victimPort1, bigIntro, t0));
  REQUIRE(link.RecordIntro(victimPort1, victimIntro, t0));
  // Replay from the same IP on a different UDP source port is rejected.
  REQUIRE(link.IsIntroReplayed(victimPort2, victimIntro, t0 + 1s));
  REQUIRE_FALSE(link.RecordIntro(victimPort2, victimIntro, t0 + 1s));

  // Same intro body from a different IP is a distinct (ip + intro) key.
  REQUIRE_FALSE(link.IsIntroReplayed(otherIP, victimIntro, t0 + 1s));

  // Flooding another bucket past multiple early rotations does not evict victim's bucket.
  const size_t floodCount = LinkLayerTestPeer::IntroReplayMaxItems * 3;
  for (size_t i = 0; i < floodCount; ++i)
  {
    (void)link.RecordIntro(otherIP, makeIntro(1000 + i), t0 + 2s);
  }
  REQUIRE(link.IsIntroReplayed(victimPort1, victimIntro, t0 + 3s));

  // Salt rotates periodically while preserving replay detection across the transition window.
  const auto saltBefore = LinkLayerTestPeer::IntroBucketSalt(link);
  const auto preRotate = t0 + LinkLayerTestPeer::IntroBucketSaltRotateInterval - 1s;
  const auto preRotateIntro = makeIntro(424242);
  REQUIRE(link.RecordIntro(victimPort1, preRotateIntro, preRotate));
  REQUIRE(LinkLayerTestPeer::IntroBucketSalt(link) == saltBefore);

  const auto afterRotate = t0 + LinkLayerTestPeer::IntroBucketSaltRotateInterval + 1s;
  REQUIRE(link.IsIntroReplayed(victimPort2, preRotateIntro, afterRotate));
  REQUIRE_FALSE(link.RecordIntro(victimPort2, preRotateIntro, afterRotate));
  REQUIRE(LinkLayerTestPeer::IntroBucketSalt(link) != saltBefore);
  REQUIRE(LinkLayerTestPeer::HasPrevIntroBucketSalt(link));

  // Once 2 * IntroReplayRotateInterval passes after rotation, previous salt is cleared.
  const auto afterGrace = afterRotate + (LinkLayerTestPeer::IntroReplayRotateInterval * 2);
  REQUIRE_FALSE(link.IsIntroReplayed(victimPort2, preRotateIntro, afterGrace));
  REQUIRE_FALSE(LinkLayerTestPeer::HasPrevIntroBucketSalt(link));
}

TEST_CASE("IWP per-IP intro rate limiter enforces N intros per minute", "[iwp]")
{
  sodium::CryptoLibSodium crypto;
  auto loop = EventLoop::create(1);
  auto keyManager = std::make_shared<KeyManager>();
  crypto.identity_keygen(keyManager->identityKey);
  crypto.encryption_keygen(keyManager->encryptionKey);
  crypto.encryption_keygen(keyManager->transportKey);
  RouterContact serverRC;
  serverRC.pubkey = keyManager->identityKey.toPublic();
  serverRC.enckey = keyManager->encryptionKey.toPublic();
  SigningLinkEventHandler events{serverRC, keyManager->identityKey, crypto};
  runtime::Actor workerActor;
  constexpr size_t limit = 3;
  auto link = std::make_shared<iwp::LinkLayer>(keyManager, loop, events, workerActor, true, limit);

  const auto t0 = 1000s;
  const SockAddr ip1Port1{"10.0.0.5", huint16_t{1090}};
  const SockAddr ip1Port2{"10.0.0.5", huint16_t{2090}};
  const SockAddr ip2{"10.0.0.6", huint16_t{1090}};

  // Same IP across ports shares the 3/min quota.
  REQUIRE(link->AllowIntro(ip1Port1, t0));
  REQUIRE(link->AllowIntro(ip1Port2, t0 + 1s));
  REQUIRE(link->AllowIntro(ip1Port1, t0 + 2s));
  REQUIRE_FALSE(link->AllowIntro(ip1Port2, t0 + 3s));

  // Rate-limited intro is still counted, keeping the IP throttled into the next window.
  REQUIRE_FALSE(link->AllowIntro(ip1Port1, t0 + 61s));

  // Unrelated IP still gets its own quota.
  REQUIRE(link->AllowIntro(ip2, t0 + 3s));

  // After a full decay window (2 minutes), ip1 is allowed again.
  REQUIRE(link->AllowIntro(ip1Port1, t0 + 120s));
}

TEST_CASE("IWP intro DoS mitigations: port-hopping flood, saturation, and isolation", "[iwp][dos]")
{
  sodium::CryptoLibSodium crypto;
  auto loop = EventLoop::create(1);
  auto keyManager = std::make_shared<KeyManager>();
  crypto.identity_keygen(keyManager->identityKey);
  crypto.encryption_keygen(keyManager->encryptionKey);
  crypto.encryption_keygen(keyManager->transportKey);
  RouterContact serverRC;
  serverRC.pubkey = keyManager->identityKey.toPublic();
  serverRC.enckey = keyManager->encryptionKey.toPublic();
  SigningLinkEventHandler events{serverRC, keyManager->identityKey, crypto};
  runtime::Actor workerActor;
  auto link = std::make_shared<iwp::LinkLayer>(keyManager, loop, events, workerActor, true);

  const auto t0 = 5000s;
  const SockAddr attackerBase{"198.51.100.1", huint16_t{10000}};
  const SockAddr benign{"203.0.113.10", huint16_t{1090}};

  SECTION("single-IP port-hopping flood is capped at DefaultMaxIntrosPerMinute and persists")
  {
    size_t allowed = 0;
    size_t denied = 0;
    for (uint16_t i = 0; i < 100; ++i)
    {
      const SockAddr src{198, 51, 100, 1, huint16_t{static_cast<uint16_t>(10000 + i)}};
      if (link->AllowIntro(src, t0 + 1s))
        ++allowed;
      else
        ++denied;
    }
    REQUIRE(allowed == iwp::LinkLayer::DefaultMaxIntrosPerMinute);
    REQUIRE(denied == 100 - iwp::LinkLayer::DefaultMaxIntrosPerMinute);

    // Benign IP is unaffected.
    REQUIRE(link->AllowIntro(benign, t0 + 1s));

    // Sustained burst (100 attempts) keeps attacker blocked halfway through the next window.
    REQUIRE_FALSE(link->AllowIntro(attackerBase, t0 + LinkLayerTestPeer::IntroRateWindow + 30s));

    // Wait out a quiet 2 * IntroRateWindow from the last denied attempt and attacker recovers.
    const auto recovered =
        t0 + LinkLayerTestPeer::IntroRateWindow + 30s + (LinkLayerTestPeer::IntroRateWindow * 2);
    REQUIRE(link->AllowIntro(attackerBase, recovered));
  }

  SECTION("rate bucket counter saturates at UINT32_MAX without wrapping around")
  {
    auto& bucket = LinkLayerTestPeer::RateBucketFor(*link, attackerBase, t0);
    bucket.lastRotate = t0;
    bucket.current = std::numeric_limits<uint32_t>::max() - 1;
    bucket.previous = 0;

    REQUIRE_FALSE(link->AllowIntro(attackerBase, t0 + 1s));
    REQUIRE(bucket.current == std::numeric_limits<uint32_t>::max());
    REQUIRE_FALSE(link->AllowIntro(attackerBase, t0 + 2s));
    REQUIRE(bucket.current == std::numeric_limits<uint32_t>::max());
  }

  SECTION("invalid-signature intro flood consumes attacker quota without poisoning valid peer")
  {
    CryptoManager cryptoManager{&crypto};
    auto testLoop = std::make_shared<TestEventLoop>();
    auto router = std::make_unique<mocks::HasherRouter>(testLoop, nullptr);
    workerActor.start("dos-worker");
    auto inbound =
        std::make_shared<iwp::LinkLayer>(keyManager, testLoop, events, workerActor, true, 5);
    inbound->Bind(router.get(), SockAddr{10, 0, 0, 1, huint16_t{1090}});
    inbound->actor().start("dos-inbound");

    SecretKey clientId;
    SecretKey clientEnc;
    crypto.identity_keygen(clientId);
    crypto.encryption_keygen(clientEnc);
    const auto validIntro = MakeRawIntroPayload(crypto, clientId, clientEnc.toPublic());
    auto badSig = validIntro;
    badSig.back() ^= byte_t{0xFF};

    // Send 10 bad-signature intros from attacker IP across different ports; all must fail.
    for (uint16_t i = 0; i < 10; ++i)
    {
      auto s = std::make_shared<iwp::Session>(
          inbound.get(), SockAddr{198, 51, 100, 99, huint16_t{static_cast<uint16_t>(2000 + i)}});
      REQUIRE_FALSE(
          llarp::test::run_on(inbound->actor(), SessionTestPeer::HandleGotIntro(*s, badSig)));
    }
    const SockAddr attackerSample{198, 51, 100, 99, huint16_t{2000}};
    const auto attackerCount =
        LinkLayerTestPeer::RateBucketFor(*inbound, attackerSample, inbound->Now()).current;
    REQUIRE(attackerCount == 10);

    // Valid intro from a separate peer IP must still succeed (not rate-limited or replay-poisoned).
    auto good =
        std::make_shared<iwp::Session>(inbound.get(), SockAddr{203, 0, 113, 42, huint16_t{3000}});
    REQUIRE(
        llarp::test::run_on(inbound->actor(), SessionTestPeer::HandleGotIntro(*good, validIntro)));

    inbound->actor().stop();
    workerActor.stop();
  }

  SECTION("empty, short, and oversized intros fail closed on replay filter and session handler")
  {
    const std::vector<byte_t> emptyBody{};
    const std::vector<byte_t> shortBody(LinkLayerTestPeer::IntroReplayBodySize - 1, byte_t{0x11});
    const std::vector<byte_t> bigBody(LinkLayerTestPeer::IntroReplayBodySize + 1, byte_t{0x22});
    const std::vector<byte_t> hugeBody(4096, byte_t{0x33});

    for (const auto& body : {emptyBody, shortBody, bigBody, hugeBody})
    {
      REQUIRE(link->IsIntroReplayed(attackerBase, body, t0));
      REQUIRE_FALSE(link->RecordIntro(attackerBase, body, t0));
    }

    auto testLoop = std::make_shared<TestEventLoop>();
    auto router = std::make_unique<mocks::HasherRouter>(testLoop, nullptr);
    workerActor.start("dos-malformed-worker");
    auto inbound =
        std::make_shared<iwp::LinkLayer>(keyManager, testLoop, events, workerActor, true);
    inbound->Bind(router.get(), SockAddr{10, 0, 0, 1, huint16_t{1090}});
    inbound->actor().start("dos-malformed-intro");
    auto s = std::make_shared<iwp::Session>(inbound.get(), attackerBase);
    // Empty and short packets are rejected by HandleGotIntro before touching rate/replay state.
    REQUIRE_FALSE(
        llarp::test::run_on(inbound->actor(), SessionTestPeer::HandleGotIntro(*s, emptyBody)));
    ILinkSession::Packet_t shortPkt(
        iwp::PacketOverhead + LinkLayerTestPeer::IntroReplayBodySize - 1, byte_t{0x44});
    REQUIRE_FALSE(
        llarp::test::run_on(inbound->actor(), SessionTestPeer::HandleGotIntro(*s, shortPkt)));
    inbound->actor().stop();
    workerActor.stop();
  }
}

TEST_CASE("IWP DecryptWorker pre-verifies single-fragment XMIT and rejects bad digest", "[iwp]")
{
  IWPSessionTestFixture f;
  auto& linkActor = f.linkLayer->actor();
  llarp::test::run_fn(linkActor, [&] { SessionTestPeer::SetStateReady(*f.session); });

  const auto key = SessionTestPeer::SessionKey(*f.session);
  auto encryptWire = [&](ILinkSession::Packet_t pkt) {
    TunnelNonce nonce{};
    std::ranges::copy(std::span{pkt.data() + HMACSIZE, nonce.size()}, nonce.begin());
    auto plain = std::span<byte_t>{pkt}.subspan(PacketOverhead);
    CryptoManager::instance()->xchacha20(plain, key, nonce);
    auto macBuf = std::span<byte_t>{pkt.data() + HMACSIZE, pkt.size() - HMACSIZE};
    CryptoManager::instance()->hmac(pkt.data(), macBuf, key);
    return pkt;
  };

  ILinkSession::Message_t validPayload(256, byte_t{0x5A});
  OutboundMessage goodMsg{42, validPayload, time_now_ms(), nullptr, 0};
  CryptoManager::instance()->shorthash(
      goodMsg.m_Digest, std::span<const byte_t>{goodMsg.data(), goodMsg.size()});
  auto goodWire = encryptWire(goodMsg.XMIT());

  OutboundMessage badMsg{43, ILinkSession::Message_t(256, byte_t{0x7B}), time_now_ms(), nullptr, 0};
  CryptoManager::instance()->shorthash(
      badMsg.m_Digest, std::span<const byte_t>{badMsg.data(), badMsg.size()});
  badMsg.m_Digest[0] ^= byte_t{0xFF};
  auto badWire = encryptWire(badMsg.XMIT());

  std::mutex deliveredMu;
  std::vector<ILinkSession::Message_t> delivered;
  f.linkEvents.onLinkMsg = [&](std::span<const byte_t> data) {
    std::scoped_lock lock{deliveredMu};
    delivered.emplace_back(data.begin(), data.end());
  };

  DecryptWorker dec;
  dec.Start(2);
  dec.Enqueue(f.session, {std::move(goodWire), std::move(badWire)});
  const auto deadline = std::chrono::steady_clock::now() + 2s;
  while (std::chrono::steady_clock::now() < deadline)
  {
    {
      std::scoped_lock lock{deliveredMu};
      if (not delivered.empty())
        break;
    }
    std::this_thread::sleep_for(1ms);
  }
  dec.Stop();
  llarp::test::wait_idle(linkActor);
  llarp::test::wait_idle(linkActor);

  std::scoped_lock lock{deliveredMu};
  REQUIRE(delivered.size() == 1);
  CHECK(delivered[0] == validPayload);
  CHECK_FALSE(f.session->HasPendingPlaintext());
}

TEST_CASE("IWP Session closed during handshake worker invoke is not resurrected", "[iwp]")
{
  IWPSessionTestFixture f;
  auto& linkActor = f.linkLayer->actor();
  auto& workerActor = f.workerActor;

  // Build a valid encrypted IntroAck packet matching f.session's key.
  ILinkSession::Packet_t introAck(iwp::PacketOverhead + 24, byte_t{0x33});
  const auto key = SessionTestPeer::SessionKey(*f.session);
  TunnelNonce nonce{};
  std::ranges::copy(std::span{introAck.data() + HMACSIZE, nonce.size()}, nonce.begin());
  auto plain = std::span<byte_t>{introAck}.subspan(PacketOverhead);
  CryptoManager::instance()->xchacha20(plain, key, nonce);
  auto macBuf = std::span<byte_t>{introAck.data() + HMACSIZE, introAck.size() - HMACSIZE};
  CryptoManager::instance()->hmac(introAck.data(), macBuf, key);

  // Hold workerActor so HandleGotIntroAck suspends inside worker.invoke(linkActor, ...).
  std::atomic<bool> inWorker{false};
  std::atomic<bool> releaseWorker{false};
  workerActor.dispatch([&inWorker, &releaseWorker]() {
    inWorker.store(true, std::memory_order_release);
    inWorker.notify_all();
    releaseWorker.wait(false, std::memory_order_acquire);
  });
  inWorker.wait(false, std::memory_order_acquire);

  std::promise<bool> handshakeRes;
  auto handshakeFut = handshakeRes.get_future();
  linkActor.dispatch(
      [sess = f.session, pkt = std::move(introAck), &handshakeRes]() mutable
          -> runtime::Task<void> {
        const bool ok = co_await SessionTestPeer::HandleGotIntroAck(*sess, std::move(pkt));
        handshakeRes.set_value(ok);
      });
  llarp::test::wait_idle(linkActor);

  // Close the session on linkActor while HandleGotIntroAck is suspended on workerActor.
  llarp::test::run_on(linkActor, f.session->Close());
  REQUIRE(SessionTestPeer::IsClosed(*f.session));

  // Release workerActor and verify HandleGotIntroAck does not resurrect the closed session.
  releaseWorker.store(true, std::memory_order_release);
  releaseWorker.notify_all();

  REQUIRE(handshakeFut.wait_for(5s) == std::future_status::ready);
  CHECK_FALSE(handshakeFut.get());
  CHECK(SessionTestPeer::IsClosed(*f.session));
}

TEST_CASE("IWP EncryptWorker DrainDeferredTXAsync exits cleanly if LinkLayer is destroyed", "[iwp]")
{
  sodium::CryptoLibSodium crypto;
  auto loop = std::make_shared<DeferredTestEventLoop>(std::thread::id{});
  auto router = std::make_unique<mocks::HasherRouter>(loop, nullptr);
  auto keyManager = std::make_shared<KeyManager>();
  crypto.identity_keygen(keyManager->identityKey);
  crypto.encryption_keygen(keyManager->encryptionKey);
  crypto.encryption_keygen(keyManager->transportKey);
  RouterContact serverRC;
  serverRC.pubkey = keyManager->identityKey.toPublic();
  serverRC.enckey = keyManager->encryptionKey.toPublic();
  SigningLinkEventHandler events{serverRC, keyManager->identityKey, crypto};
  runtime::Actor workerActor;
  workerActor.start("test-iwp-drain-w");

  auto link = std::make_shared<iwp::LinkLayer>(keyManager, loop, events, workerActor, true);
  link->Bind(router.get(), SockAddr{10, 0, 0, 1, huint16_t{1090}});
  auto session = std::make_shared<iwp::Session>(link.get(), SockAddr{"10.0.0.9", huint16_t{1090}});

  // Enqueue a deferred TX batch: DeferredTestEventLoop suspends DrainDeferredTXAsync at
  // loop->schedule().
  std::vector<ILinkSession::Packet_t> batch{ILinkSession::Packet_t(64, byte_t{0xAA})};
  SessionTestPeer::EnqueueDeferredTX(session, loop, std::move(batch));
  REQUIRE(SessionTestPeer::DeferredUDPCount(*session) == 1);

  // Destroy LinkLayer while DrainDeferredTXAsync is still queued on loop.
  link.reset();

  // Flushing scheduled coroutines must drop the deferred batch cleanly without dereferencing
  // Session::m_Parent.
  REQUIRE_NOTHROW(loop->flush_scheduled());
  CHECK(SessionTestPeer::DeferredUDPCount(*session) == 0);
  CHECK(SessionTestPeer::TotalDroppedTX(*session) == 1);

  workerActor.stop();
}

TEST_CASE("IWP InboundMessage reassembles out-of-order, duplicate, and max-size fragments", "[iwp]")
{
  llarp::sodium::CryptoLibSodium crypto;
  const auto t0 = time_now_ms();
  constexpr size_t total_size = MAX_LINK_MSG_SIZE;
  constexpr size_t frag_count = total_size / FragmentSize;
  REQUIRE(frag_count == 8);

  std::vector<byte_t> expected(total_size);
  for (size_t i = 0; i < total_size; ++i)
    expected[i] = static_cast<byte_t>((i * 17u + 3u) & 0xffu);

  ShortHash digest;
  REQUIRE(crypto.shorthash(digest, expected));

  InboundMessage rx{42, static_cast<uint16_t>(total_size), digest, t0};
  REQUIRE_FALSE(rx.IsCompleted());
  REQUIRE_FALSE(rx.HasFragmentGap());

  const std::array<size_t, 8> order{7, 3, 0, 5, 1, 6, 2, 4};
  for (size_t step = 0; step < order.size(); ++step)
  {
    const size_t idx = order[step];
    const auto offset = static_cast<uint16_t>(idx * FragmentSize);
    const std::span<const byte_t> frag{expected.data() + offset, FragmentSize};
    rx.HandleData(offset, frag, t0 + std::chrono::milliseconds{static_cast<int64_t>(step + 1)});
    if (step == 0)
    {
      CHECK(rx.HasFragmentGap());
      CHECK_FALSE(rx.IsCompleted());
    }
    if (step + 1 < order.size())
      CHECK_FALSE(rx.IsCompleted());
  }

  // Delivering a duplicate fragment after completion must keep message valid and complete.
  rx.HandleData(0, std::span<const byte_t>{expected.data(), FragmentSize}, t0 + 100ms);
  CHECK(rx.IsCompleted());
  CHECK_FALSE(rx.HasFragmentGap());
  CHECK(rx.AcksBitmask() == byte_t{0xff});
  CHECK(rx.m_Data == expected);
  CHECK(rx.Verify());

  // Flipping one byte must fail digest verification.
  rx.m_Data[total_size / 2] ^= byte_t{0x01};
  CHECK_FALSE(rx.Verify());
}

TEST_CASE("IWP InboundMessage rejects oversized tail fragment and detects timeout", "[iwp]")
{
  llarp::sodium::CryptoLibSodium crypto;
  const auto t0 = time_now_ms();
  constexpr size_t tail_len = 300;
  constexpr size_t total_size = FragmentSize + tail_len;

  std::vector<byte_t> expected(total_size);
  for (size_t i = 0; i < total_size; ++i)
    expected[i] = static_cast<byte_t>((i * 29u + 11u) & 0xffu);

  ShortHash digest;
  REQUIRE(crypto.shorthash(digest, expected));

  InboundMessage rx{43, static_cast<uint16_t>(total_size), digest, t0};

  // Oversized tail fragment (full FragmentSize at offset FragmentSize exceeds total_size).
  std::vector<byte_t> oversized_tail(FragmentSize, byte_t{0xEE});
  rx.HandleData(static_cast<uint16_t>(FragmentSize), oversized_tail, t0 + 5ms);
  CHECK_FALSE(rx.m_Acks.test(1));
  CHECK_FALSE(rx.IsCompleted());

  // Out-of-bounds offset past total_size must be ignored.
  rx.HandleData(static_cast<uint16_t>(FragmentSize * 2), oversized_tail, t0 + 6ms);
  CHECK(rx.m_Acks.none());

  // Deliver valid fragment 0 and exact tail fragment 1.
  rx.HandleData(0, std::span<const byte_t>{expected.data(), FragmentSize}, t0 + 10ms);
  rx.HandleData(
      static_cast<uint16_t>(FragmentSize),
      std::span<const byte_t>{expected.data() + FragmentSize, tail_len},
      t0 + 20ms);
  CHECK(rx.IsCompleted());
  CHECK(rx.Verify());

  // Timeout check relative to last activity.
  CHECK_FALSE(rx.IsTimedOut(t0 + 20ms));
  CHECK(rx.IsTimedOut(t0 + 20ms + 60s));
}
