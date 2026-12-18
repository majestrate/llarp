#include <llarp/iwp/hasher.hpp>
#include <llarp/iwp/message_buffer.hpp>
#include <llarp/ev/ev.hpp>
#include <llarp/util/compare_ptr.hpp>
#include <llarp/util/priority_queue.hpp>
#include <llarp/util/time.hpp>

#include <catch2/catch.hpp>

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
