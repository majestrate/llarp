#include <llarp/util/alloc.h>
#include <llarp/iwp/message_buffer.hpp>
#include <llarp/iwp/session.hpp>
#include <llarp/crypto/crypto.hpp>
#include <llarp/util/logging.hpp>

#include <utility>
#include <algorithm>

namespace llarp::iwp
{
  static auto logcat = log::Cat("iwp");

  OutboundMessage::OutboundMessage(
      uint64_t msgid,
      ILinkSession::Message_t msg,
      llarp_time_t now,
      ILinkSession::DeliveryResolver* resolver,
      uint16_t priority)
      : m_Data{std::move(msg)}
      , m_MsgID{msgid}
      , m_Resolver{resolver}
      , m_LastFlush{now}
      , m_StartedAt{now}
      , m_ResendPriority{priority}
  {
    m_Acks.set(0);
    m_Digest.fill(0);
  }

  ILinkSession::Packet_t
  OutboundMessage::XMIT() const
  {
    size_t extra = std::min(m_Data.size(), FragmentSize);
    auto xmit = CreatePacket(Command::eXMIT, 10 + 32 + extra, 0, 0);
    llarp::write_host_as_big(
        static_cast<uint16_t>(m_Data.size()), xmit.data() + CommandOverhead + PacketOverhead);
    llarp::write_host_as_big(m_MsgID, xmit.data() + 2 + CommandOverhead + PacketOverhead);
    std::ranges::copy(m_Digest, xmit.data() + 10 + CommandOverhead + PacketOverhead);
    std::ranges::copy(
        std::span{m_Data.data(), extra}, xmit.data() + 10 + CommandOverhead + PacketOverhead + 32);
    return xmit;
  }

  void
  OutboundMessage::Completed()
  {
    if (auto* resolver = std::exchange(m_Resolver, nullptr))
    {
      resolver->Resolve(ILinkSession::DeliveryStatus::eDeliverySuccess);
    }
  }

  bool
  OutboundMessage::ShouldFlush(llarp_time_t now) const
  {
    if (IsZero(m_Digest))
      return false;
    return now - m_LastFlush >= TXFlushInterval;
  }

  bool
  OutboundMessage::ShouldRespondToNACK(llarp_time_t now) const
  {
    static constexpr llarp_time_t NACKCooldown = 50ms;
    if (IsZero(m_Digest))
      return false;
    return m_LastNACK == 0s || now - m_LastNACK >= NACKCooldown;
  }

  void
  OutboundMessage::Ack(byte_t bitmask)
  {
    if (not m_ReceivedACK)
    {
      m_Acks = std::bitset<8>(bitmask);
      m_ReceivedACK = true;
    }
    else
    {
      m_Acks |= std::bitset<8>(bitmask);
    }
  }

  void
  OutboundMessage::FlushUnAckedInto(
      std::vector<ILinkSession::Packet_t>& out,
      llarp_time_t now,
      bool resend_xmit,
      std::optional<size_t> max_frag_idx)
  {
    bool sent_any = false;
    if (resend_xmit && (not m_ReceivedACK || not m_Acks.test(0)))
    {
      out.emplace_back(XMIT());
      sent_any = true;
    }
    /// overhead for a data packet in plaintext
    static constexpr size_t Overhead = 10;
    const auto datasz = m_Data.size();
    for (size_t idx = 0; idx < datasz; idx += FragmentSize)
    {
      const size_t frag_idx = idx / FragmentSize;
      if (frag_idx >= m_Acks.size() || (max_frag_idx.has_value() && frag_idx >= *max_frag_idx))
        break;
      if (not m_Acks.test(frag_idx))
      {
        const size_t fragsz = idx + FragmentSize < datasz ? FragmentSize : datasz - idx;
        auto frag = CreatePacket(Command::eDATA, fragsz + Overhead, 0, 0);
        llarp::write_host_as_big(static_cast<uint16_t>(idx), frag.data() + 2 + PacketOverhead);
        llarp::write_host_as_big(m_MsgID, frag.data() + 4 + PacketOverhead);
        std::ranges::copy(
            std::span{m_Data}.subspan(idx, fragsz), frag.data() + PacketOverhead + Overhead + 2);
        out.emplace_back(std::move(frag));
        sent_any = true;
      }
    }
    if (sent_any || not max_frag_idx.has_value())
      m_LastFlush = now;
  }

  void
  OutboundMessage::FlushUnAcked(
      std::function<void(ILinkSession::Packet_t)> sendpkt,
      llarp_time_t now,
      bool resend_xmit,
      std::optional<size_t> max_frag_idx)
  {
    std::vector<ILinkSession::Packet_t> pkts;
    FlushUnAckedInto(pkts, now, resend_xmit, max_frag_idx);
    for (auto& pkt : pkts)
      sendpkt(std::move(pkt));
  }

  bool
  OutboundMessage::IsTransmitted() const
  {
    const auto sz = m_Data.size();
    for (size_t idx = 0; idx < sz; idx += FragmentSize)
    {
      const size_t frag_idx = idx / FragmentSize;
      if (frag_idx >= m_Acks.size() || not m_Acks.test(frag_idx))
        return false;
    }
    return true;
  }

  bool
  OutboundMessage::IsTimedOut(const llarp_time_t now) const
  {
    // TODO: make configurable by outbound message deliverer
    return now > m_StartedAt && now - m_StartedAt > DeliveryTimeout;
  }

  void
  OutboundMessage::InformTimeout()
  {
    if (auto* resolver = std::exchange(m_Resolver, nullptr))
    {
      resolver->Resolve(ILinkSession::DeliveryStatus::eDeliveryTimeout);
    }
  }

  InboundMessage::InboundMessage(uint64_t msgid, uint16_t sz, ShortHash h, llarp_time_t now)
      : m_Data(size_t{sz})
      , m_Digset{std::move(h)}
      , m_MsgID(msgid)
      , m_LastACKSent{now}
      , m_LastActiveAt{now}
  {}

  void
  InboundMessage::HandleData(uint16_t idx, std::span<const byte_t> buf, llarp_time_t now)
  {
    const size_t frag_idx = size_t{idx} / FragmentSize;
    if (idx % FragmentSize != 0 || frag_idx >= m_Acks.size()
        || size_t{idx} + buf.size() > m_Data.size())
    {
      log::warning(logcat, "invalid fragment offset {}", idx);
      return;
    }
    byte_t* dst = m_Data.data() + idx;
    std::ranges::copy(buf, dst);
    m_Acks.set(frag_idx);
    log::trace(logcat, "got fragment {}", frag_idx);
    m_LastActiveAt = now;
  }

  ILinkSession::Packet_t
  InboundMessage::ACKS() const
  {
    auto acks = CreatePacket(Command::eACKS, 9);
    llarp::write_host_as_big(m_MsgID, acks.data() + CommandOverhead + PacketOverhead);
    acks[PacketOverhead + 10] = AcksBitmask();
    return acks;
  }

  byte_t
  InboundMessage::AcksBitmask() const
  {
    return byte_t{(byte_t)m_Acks.to_ulong()};
  }

  bool
  InboundMessage::IsCompleted() const
  {
    const auto sz = m_Data.size();
    for (size_t idx = 0; idx < sz; idx += FragmentSize)
    {
      const size_t frag_idx = idx / FragmentSize;
      if (frag_idx >= m_Acks.size() || not m_Acks.test(frag_idx))
        return false;
    }
    return true;
  }

  bool
  InboundMessage::ShouldSendACKS(llarp_time_t now) const
  {
    return now > m_LastACKSent + ACKResendInterval;
  }

  bool
  InboundMessage::HasFragmentGap() const
  {
    const auto sz = m_Data.size();
    bool sawMissing = false;
    for (size_t idx = 0; idx < sz; idx += FragmentSize)
    {
      const size_t frag_idx = idx / FragmentSize;
      if (frag_idx >= m_Acks.size())
        break;
      if (not m_Acks.test(frag_idx))
        sawMissing = true;
      else if (sawMissing)
        return true;
    }
    return false;
  }

  bool
  InboundMessage::ShouldSendGapACK(llarp_time_t now) const
  {
    static constexpr llarp_time_t GapACKInterval = 25ms;
    return HasFragmentGap() and now >= m_LastACKSent + GapACKInterval;
  }

  bool
  InboundMessage::IsTimedOut(const llarp_time_t now) const
  {
    return now > m_LastActiveAt && now - m_LastActiveAt > ReceivalTimeout;
  }

  ILinkSession::Packet_t
  InboundMessage::MakeACKS(llarp_time_t now)
  {
    m_LastACKSent = now;
    return ACKS();
  }

  void
  InboundMessage::SendACKS(std::function<void(ILinkSession::Packet_t)> sendpkt, llarp_time_t now)
  {
    sendpkt(MakeACKS(now));
  }

  bool
  InboundMessage::Verify() const
  {
    ShortHash gotten;
    const std::span<const byte_t> buf(m_Data);
    CryptoManager::instance()->shorthash(gotten, buf);
    return ConstTimeEq(gotten, m_Digset);
  }

  size_t
  OutboundMessage::size() const
  {
    return m_Data.size();
  }

  const byte_t*
  OutboundMessage::data() const
  {
    return m_Data.data();
  }

  bool
  OutboundMessage::operator>(const OutboundMessage& other) const
  {
    // higher m_ResendPriority first, then lower m_MsgID (oldest first)
    if (m_ResendPriority != other.m_ResendPriority)
      return m_ResendPriority < other.m_ResendPriority;
    return m_MsgID > other.m_MsgID;
  }

  uint64_t
  InboundMessage::msgid() const
  {
    return m_MsgID;
  }
}  // namespace llarp::iwp
