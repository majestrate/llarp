#include <llarp/iwp/hasher.hpp>
#include <llarp/iwp/linklayer.hpp>
#include <llarp/iwp/message_buffer.hpp>
#include <llarp/iwp/session.hpp>
#include <llarp/crypto/crypto_libsodium.hpp>
#include <llarp/ev/ev.hpp>
#include <llarp/ev/udp_handle.hpp>
#include <llarp/router/i_outbound_message_handler.hpp>
#include <llarp/router/router.hpp>
#include <mocks/mock_hasher.hpp>
#include <llarp/util/compare_ptr.hpp>
#include <llarp/util/priority_queue.hpp>
#include <llarp/util/time.hpp>

#include <actor_test_util.hpp>
#include <catch2/catch.hpp>

#include <array>
#include <memory>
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
    ILinkSession::DeliveryWaiter& waiter;

    bool
    await_ready() const noexcept
    {
      return false;
    }

    void
    await_suspend(std::coroutine_handle<> h) const noexcept
    {
      waiter.handle = h;
    }

    ILinkSession::DeliveryStatus
    await_resume() const noexcept
    {
      return waiter.status;
    }
  };

  void
  AwaitDelivery(
      runtime::Actor& actor,
      ILinkSession::DeliveryWaiter& waiter,
      std::function<void(ILinkSession::DeliveryStatus)> on_done)
  {
    actor.dispatch(
        [&waiter, cb = std::move(on_done)]() mutable -> runtime::Task<void> {
          const auto st = co_await DirectWaiterAwaiter{waiter};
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
        [s = std::move(session), m = std::move(msg), cb = std::move(on_done)]() mutable
        -> runtime::Task<void> {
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
  ILinkSession::DeliveryWaiter waiter{};
  AwaitDelivery(actor, waiter, [&](ILinkSession::DeliveryStatus st) { got = st; });
  llarp::test::wait_idle(actor);
  ILinkSession::Message_t data(64, byte_t{0x11});
  OutboundMessage msg{2, std::move(data), time_now_ms(), &waiter, 0};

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

      explicit StubLinkEventHandler(const RouterContact& r) : rc{r}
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

      linkLayer = std::make_shared<iwp::LinkLayer>(
          keyManager, router->loop(), linkEvents, workerActor, false);

      linkLayer->Bind(router.get(), SockAddr{10, 0, 0, 1, huint16_t{1090}});
      session = std::make_shared<iwp::Session>(linkLayer.get(), remoteRC, remoteAI);
      auto& linkActor = linkLayer->actor();
      linkActor.start("iwp-test-link");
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
    ILinkSession::DeliveryWaiter waiter{};
    AwaitDelivery(actor, waiter, [&](ILinkSession::DeliveryStatus st) {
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
        1, ILinkSession::Message_t(32, byte_t{0xaa}), now, &waiter, 0);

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
    ILinkSession::DeliveryWaiter waiter{};
    AwaitDelivery(actor, waiter, [&](ILinkSession::DeliveryStatus st) {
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
        2, ILinkSession::Message_t(32, byte_t{0xbb}), now, &waiter, 0);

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
      return s.HandleACKS(pkt);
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

    static bool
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
    BulkMessageGroupCount(const Session& s)
    {
      return s.m_EncryptBulkMsgs.size();
    }

    static size_t
    BulkMessageGroupSize(const Session& s, size_t idx)
    {
      return s.m_EncryptBulkMsgs.at(idx).size();
    }

    static std::vector<ILinkSession::Packet_t>
    TakeBulkCryptoQueue(Session& s)
    {
      return s.TakeBulkCryptoQueue();
    }

    static bool
    IsBackpressured(const Session& s)
    {
      return s.m_Backpressured.load(std::memory_order_acquire);
    }

    static void
    FillTXToBulkLimit(Session& s)
    {
      const auto now = s.m_Parent->Now();
      while (s.m_TXMsgs.size() < MaxSendQueueSize)
      {
        const auto id = s.m_TXID++;
        s.m_TXMsgs.emplace(
            id, OutboundMessage{id, ILinkSession::Message_t(64, byte_t{0x01}), now, nullptr, 0});
      }
      s.UpdateTXBacklog(false);
    }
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
    llarp::test::run_fn(linkActor, [&] {
      SessionTestPeer::SetStartedAt(*f.session, 1, now + DeliveryTimeout);
    });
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

  linkActor.dispatch(
      [s = f.session, &ack] { return SessionTestPeer::HandleACKS(*s, ack); });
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
  REQUIRE_FALSE(SessionTestPeer::Decrypt(*f.session, pkt));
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
    });

    REQUIRE(SessionTestPeer::PriorityEncryptCount(*f.session) == 1);
    REQUIRE(SessionTestPeer::BulkMessageGroupCount(*f.session) == 2);
    REQUIRE(SessionTestPeer::BulkMessageGroupSize(*f.session, 0) == 3);
    REQUIRE(SessionTestPeer::BulkMessageGroupSize(*f.session, 1) == 2);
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

  SECTION("bulk TX flushes fragments contiguously in TXID order without shorter messages overtaking")
  {
    std::vector<ILinkSession::Packet_t> wire;
    llarp::test::run_fn(linkActor, [&] {
      auto bulk0 = ILinkSession::Message_t(FragmentSize * 2 + 64, byte_t{0x10});
      auto bulk1 = ILinkSession::Message_t(512, byte_t{0x20});
      auto bulk2 = ILinkSession::Message_t(FragmentSize + 128, byte_t{0x30});
      REQUIRE(f.session->QueueMessageBuffer(bulk0, 0));
      REQUIRE(f.session->QueueMessageBuffer(bulk1, 0));
      REQUIRE(f.session->QueueMessageBuffer(bulk2, 0));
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
