#include <llarp/iwp/hasher.hpp>
#include <llarp/iwp/linklayer.hpp>
#include <llarp/iwp/message_buffer.hpp>
#include <llarp/iwp/session.hpp>
#include <llarp/crypto/crypto_libsodium.hpp>
#include <llarp/ev/ev.hpp>
#include <llarp/ev/udp_handle.hpp>
#include <llarp/router/router.hpp>
#include <llarp/util/compare_ptr.hpp>
#include <llarp/util/priority_queue.hpp>
#include <llarp/util/time.hpp>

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

TEST_CASE("IWP OutboundMessage InformTimeout delivers eDeliveryTimeout", "[iwp]")
{
  ILinkSession::DeliveryStatus got = ILinkSession::DeliveryStatus::eDeliverySuccess;
  ILinkSession::Message_t data(64, byte_t{0x11});
  OutboundMessage msg{
      2, std::move(data), time_now_ms(), [&](ILinkSession::DeliveryStatus st) { got = st; }, 0};

  msg.InformTimeout();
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
    explicit NoopUDPHandle(ReceiveFunc recv) : llarp::UDPHandle{std::move(recv)}
    {}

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
    send(const llarp::SockAddr&, std::span<const byte_t>) override
    {
      return true;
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

    void
    call_soon(std::function<void()>) override
    {}

    void
    call_later(llarp_time_t, std::function<void()>) override
    {}

    std::shared_ptr<EventLoopPoller>
    add_poller(int, std::function<void()>) override
    {
      return nullptr;
    }

    bool
    add_network_interface(
        std::shared_ptr<vpn::NetworkInterface>, std::function<void(net::IPPacket)>) override
    {
      return false;
    }

    bool
    add_ticker(std::function<void()>) override
    {
      return false;
    }

    void
    stop() override
    {}

    std::shared_ptr<UDPHandle>
    make_udp(UDPReceiveFunc on_recv) override
    {
      return std::make_shared<NoopUDPHandle>(std::move(on_recv));
    }

    std::shared_ptr<EventLoopWakeup>
    make_waker(std::function<void()>) override
    {
      return std::make_shared<NoopWakeup>();
    }

    std::shared_ptr<EventLoopRepeater>
    make_repeater() override
    {
      return nullptr;
    }

    bool
    inEventLoop() const override
    {
      return true;
    }

    void
    wakeup() override
    {}

    void
    queue_work(std::unique_ptr<EventLoopWork>) override
    {}

    void
    queue_slow_work(std::unique_ptr<EventLoopWork>) override
    {}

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
    std::unique_ptr<Router> router;
    RouterContact localRC;
    RouterContact remoteRC;
    AddressInfo remoteAI;
    std::shared_ptr<iwp::LinkLayer> linkLayer;
    std::shared_ptr<iwp::Session> session;

    IWPSessionTestFixture()
    {
      loop = std::make_shared<TestEventLoop>();
      router = std::make_unique<Router>(loop, nullptr);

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
          keyManager,
          router->loop(),
          [this]() -> const RouterContact& { return localRC; },
          [](ILinkSession*, std::span<const byte_t>) { return true; },
          [](Signature&, std::span<const byte_t>) { return true; },
          [](RouterContact) {},
          [](ILinkSession*, bool) { return true; },
          [](RouterContact, RouterContact) { return true; },
          [](ILinkSession*) {},
          [](RouterID) {},
          []() {},
          [](Work_t) {},
          false);

      linkLayer->Bind(router.get(), SockAddr{10, 0, 0, 1, huint16_t{1090}});
      session = std::make_shared<iwp::Session>(linkLayer.get(), remoteRC, remoteAI);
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
    int calls = 0;
    std::unique_ptr<OutboundMessage> msg;
    msg = std::make_unique<OutboundMessage>(
        1,
        ILinkSession::Message_t(32, byte_t{0xaa}),
        now,
        [&](ILinkSession::DeliveryStatus st) {
          REQUIRE(st == ILinkSession::DeliveryStatus::eDeliveryTimeout);
          ++calls;
          if (msg)
          {
            msg->InformTimeout();
            msg->Completed();
            msg.reset();
          }
        },
        0);

    msg->InformTimeout();
    REQUIRE(calls == 1);
    REQUIRE(msg == nullptr);
  }

  SECTION("Completed does not double-fire or UAF when callback destroys message")
  {
    int calls = 0;
    std::unique_ptr<OutboundMessage> msg;
    msg = std::make_unique<OutboundMessage>(
        2,
        ILinkSession::Message_t(32, byte_t{0xbb}),
        now,
        [&](ILinkSession::DeliveryStatus st) {
          REQUIRE(st == ILinkSession::DeliveryStatus::eDeliverySuccess);
          ++calls;
          if (msg)
          {
            msg->Completed();
            msg->InformTimeout();
            msg.reset();
          }
        },
        0);

    msg->Completed();
    REQUIRE(calls == 1);
    REQUIRE(msg == nullptr);
  }
}

namespace llarp::iwp
{
  struct SessionTestPeer
  {
    static void
    HandleACKS(Session& s, const ILinkSession::Packet_t& pkt)
    {
      s.HandleACKS(pkt);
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
  };
}  // namespace llarp::iwp

TEST_CASE("IWP Session::Tick handles timeout callback calling Close() reentrantly", "[iwp]")
{
  IWPSessionTestFixture f;

  SECTION("both messages timed out in same Tick")
  {
    int first_calls = 0;
    int second_calls = 0;
    ILinkSession::DeliveryStatus first_status = ILinkSession::DeliveryStatus::eDeliverySuccess;
    ILinkSession::DeliveryStatus second_status = ILinkSession::DeliveryStatus::eDeliverySuccess;

    REQUIRE(f.session->SendMessageBuffer(
        ILinkSession::Message_t(64, byte_t{0x01}), [&](ILinkSession::DeliveryStatus st) {
          ++first_calls;
          first_status = st;
          f.session->Close();
        }));
    REQUIRE(f.session->SendMessageBuffer(
        ILinkSession::Message_t(64, byte_t{0x02}), [&](ILinkSession::DeliveryStatus st) {
          ++second_calls;
          second_status = st;
        }));

    const auto future = f.linkLayer->Now() + DeliveryTimeout + 10ms;
    f.session->Tick(future);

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

    REQUIRE(f.session->SendMessageBuffer(
        ILinkSession::Message_t(64, byte_t{0x01}), [&](ILinkSession::DeliveryStatus st) {
          ++first_calls;
          first_status = st;
          f.session->Close();
        }));
    REQUIRE(f.session->SendMessageBuffer(
        ILinkSession::Message_t(64, byte_t{0x02}), [&](ILinkSession::DeliveryStatus st) {
          ++second_calls;
          second_status = st;
        }));

    const auto now = f.linkLayer->Now();
    SessionTestPeer::SetStartedAt(*f.session, 1, now + DeliveryTimeout);
    const auto future = now + DeliveryTimeout + 10ms;
    f.session->Tick(future);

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

  int first_calls = 0;
  int second_calls = 0;
  ILinkSession::DeliveryStatus first_status = ILinkSession::DeliveryStatus::eDeliveryTimeout;
  ILinkSession::DeliveryStatus second_status = ILinkSession::DeliveryStatus::eDeliverySuccess;

  REQUIRE(f.session->SendMessageBuffer(
      ILinkSession::Message_t(64, byte_t{0x01}), [&](ILinkSession::DeliveryStatus st) {
        ++first_calls;
        first_status = st;
        f.session->Close();
      }));
  REQUIRE(f.session->SendMessageBuffer(
      ILinkSession::Message_t(64, byte_t{0x02}), [&](ILinkSession::DeliveryStatus st) {
        ++second_calls;
        second_status = st;
      }));

  auto ack = CreatePacket(Command::eACKS, 9, 0, 0);
  oxenc::write_host_as_big(uint64_t{0}, ack.data() + CommandOverhead + PacketOverhead);
  ack[PacketOverhead + 10] = byte_t{0b0000'0001};

  SessionTestPeer::HandleACKS(*f.session, ack);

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

  std::array<int, 3> calls{0, 0, 0};
  std::array<ILinkSession::DeliveryStatus, 3> status{
      ILinkSession::DeliveryStatus::eDeliveryDropped,
      ILinkSession::DeliveryStatus::eDeliveryDropped,
      ILinkSession::DeliveryStatus::eDeliveryDropped};

  REQUIRE(f.session->SendMessageBuffer(
      ILinkSession::Message_t(64, byte_t{0x01}), [&](ILinkSession::DeliveryStatus st) {
        ++calls[0];
        status[0] = st;
        f.session->Close();
      }));
  REQUIRE(f.session->SendMessageBuffer(
      ILinkSession::Message_t(64, byte_t{0x02}), [&](ILinkSession::DeliveryStatus st) {
        ++calls[1];
        status[1] = st;
      }));
  REQUIRE(f.session->SendMessageBuffer(
      ILinkSession::Message_t(64, byte_t{0x03}), [&](ILinkSession::DeliveryStatus st) {
        ++calls[2];
        status[2] = st;
      }));

  auto mack = CreatePacket(Command::eMACK, 1 + (2 * sizeof(uint64_t)), 0, 0);
  mack[PacketOverhead + CommandOverhead] = byte_t{2};
  byte_t* ptr = mack.data() + PacketOverhead + CommandOverhead + 1;
  oxenc::write_host_as_big(uint64_t{0}, ptr);
  oxenc::write_host_as_big(uint64_t{1}, ptr + sizeof(uint64_t));

  SessionTestPeer::HandleMACK(*f.session, mack);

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
