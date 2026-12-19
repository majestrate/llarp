#include <llarp/util/alloc.h>
#include "session.hpp"
#include <algorithm>
#include "linklayer.hpp"
#include "worker.hpp"
#include <llarp/messages/link_intro.hpp>

#include <llarp/util/compare_ptr.hpp>
#include <llarp/router/abstractrouter.hpp>
#include <llarp/crypto/crypto.hpp>

#include <queue>
#include <utility>

namespace llarp::iwp
{
  static auto logcat = log::Cat("iwp");

  ILinkSession::Packet_t
  CreatePacket(Command cmd, size_t plainsize, size_t minpad, size_t variance)
  {
    const size_t pad = minpad > 0 ? minpad + (variance > 0 ? randint() % variance : 0) : 0;
    ILinkSession::Packet_t pkt(PacketOverhead + plainsize + pad + CommandOverhead);
    // randomize pad
    if (pad)
    {
      CryptoManager::instance()->randbytes(
          pkt.data() + PacketOverhead + CommandOverhead + plainsize, pad);
    }
    // randomize nounce
    CryptoManager::instance()->randbytes(pkt.data() + HMACSIZE, TUNNONCESIZE);
    pkt[PacketOverhead] = llarp::constants::proto_version;
    pkt[PacketOverhead + 1] = cmd;
    return pkt;
  }

  constexpr size_t PlaintextQueueSize = 512;

  Session::Session(LinkLayer* p, const RouterContact& rc, const AddressInfo& ai)
      : m_State{State::Initial}
      , m_Inbound{false}
      , m_Parent(p)
      , m_CreatedAt{p->Now()}
      , m_RemoteAddr{ai}
      , m_ChosenAI(ai)
      , m_RemoteRC(rc)
      , m_LastTX{m_CreatedAt.count()}
      , m_PlaintextRecv{PlaintextQueueSize}
  {
    Zero(token);
    m_PlaintextEmpty.test_and_set();
    GotLIM = [this](const LinkIntroMessage* msg) { return GotOutboundLIM(msg); };
    {
      ShortHash h{};
      MemWipe wipe{&h};
      CryptoManager::instance()->shorthash(h, std::span<const byte_t>{rc.pubkey});
      m_SessionKey = h.data();
    }
  }

  Session::Session(LinkLayer* p, const SockAddr& from)
      : m_State{State::Initial}
      , m_Inbound{true}
      , m_Parent(p)
      , m_CreatedAt{p->Now()}
      , m_RemoteAddr{from}
      , m_LastTX{m_CreatedAt.count()}
      , m_PlaintextRecv{PlaintextQueueSize}
  {
    Randomize(token);
    m_PlaintextEmpty.test_and_set();
    GotLIM = [this](const LinkIntroMessage* msg) { return GotInboundLIM(msg); };
    const PubKey pk = m_Parent->GetOurRC().pubkey;
    {
      ShortHash h{};
      MemWipe wipe{&h};
      CryptoManager::instance()->shorthash(h, std::span<const byte_t>{pk});
      m_SessionKey = h.data();
    }
  }

  void
  Session::Send_LL(const byte_t* buf, size_t sz)
  {
    log::debug(logcat, "send {} bytes to {}", sz, m_RemoteAddr);
    const std::span<const byte_t> pkt(buf, sz);
    m_Parent->SendTo_LL(m_RemoteAddr, pkt);
    m_LastTX.store(time_now_ms().count(), std::memory_order_relaxed);
    m_TXRate.fetch_add(sz, std::memory_order_relaxed);
  }

  bool
  Session::GotInboundLIM(const LinkIntroMessage* msg)
  {
    if (not msg->Verify())
    {
      LogError("Inbound LIM verify Error from ", m_RemoteAddr);
      return false;
    }

    if (msg->rc.pubkey != m_ExpectedIdent)
    {
      LogError(
          "ident key mismatch from ", m_RemoteAddr, " ", msg->rc.pubkey, " != ", m_ExpectedIdent);
      return false;
    }
    m_State = State::Ready;
    GotLIM = [this](const LinkIntroMessage* lim) { return GotRenegLIM(lim); };
    m_RemoteRC = msg->rc;
    if (not m_Parent->MapAddr(m_RemoteRC.pubkey, this))
      return false;
    return m_Parent->SessionEstablished(this, true);
  }

  bool
  Session::GotOutboundLIM(const LinkIntroMessage* msg)
  {
    if (not msg->Verify())
    {
      LogError("Outbound LIM verify error from ", m_RemoteAddr);
      return false;
    }
    if (msg->rc.pubkey != m_RemoteRC.pubkey)
    {
      LogError("ident key mismatch");
      return false;
    }

    m_RemoteRC = msg->rc;
    GotLIM = [this](const LinkIntroMessage* lim) { return GotRenegLIM(lim); };
    assert(shared_from_this().use_count() > 1);
    SendOurLIM([self = shared_from_this()](ILinkSession::DeliveryStatus st) {
      if (st == ILinkSession::DeliveryStatus::eDeliverySuccess)
      {
        self->m_State = State::Ready;
        if (self->m_Parent->MapAddr(self->m_RemoteRC.pubkey, self.get()))
          self->m_Parent->SessionEstablished(self.get(), false);
        else
          self->Close();
      }
      else
      {
        self->Close();
      }
    });
    return true;
  }

  void
  Session::SendOurLIM(ILinkSession::CompletionHandler h)
  {
    LinkIntroMessage msg;
    msg.rc = m_Parent->GetOurRC();
    Randomize(msg.N);
    msg.P = 60000;
    if (not msg.Sign(m_Parent->Sign))
    {
      LogError("failed to sign our RC for ", m_RemoteAddr);
      return;
    }
    ILinkSession::Message_t data(LinkIntroMessage::MaxSize + PacketOverhead);
    auto storage = std::span<byte_t>(data);
    auto buf = storage;
    if (not msg.BEncode(buf))
    {
      LogError("failed to encode LIM for ", m_RemoteAddr);
      return;
    }
    data.resize(llarp::span_consumed(storage, buf).size());
    if (not SendMessageBuffer(std::move(data), h))
    {
      LogError("failed to send LIM to ", m_RemoteAddr);
      return;
    }
    LogTrace("sent LIM to ", m_RemoteAddr);
  }

  void
  Session::EncryptAndSend(ILinkSession::Packet_t data)
  {
    if (m_State == State::LinkIntro or m_State == State::Ready)
      log::debug(logcat, "Command {} to {}", int(data[PacketOverhead + 1]), m_RemoteAddr);

    m_EncryptNext.emplace_back(std::move(data));
    if (!IsEstablished())
    {
      for (auto& pkt : m_EncryptNext)
        EncryptWorker::EncryptPacket(this, std::move(pkt));
      m_EncryptNext = CryptoQueue_t{};
    }
    TriggerPump();
  }

  void
  Session::Close()
  {
    if (m_State == State::Closed)
      return;
    auto keepalive = weak_from_this().lock();
    auto close_msg = CreatePacket(Command::eCLOS, 0, 16, 16);
    m_Parent->UnmapAddr(m_RemoteAddr);
    m_State = State::Closed;
    m_ToHash.clear();
    // Notify any in-flight outbound messages so callers (e.g., LRCM/LRSM) do not hang until timeout
    auto pending = std::exchange(m_TXMsgs, {});
    for (auto& [id, msg] : pending)
    {
      m_Stats.totalDroppedTX++;
      if (not IsZero(msg.m_Digest) && m_Stats.totalInFlightTX > 0)
        m_Stats.totalInFlightTX--;
      msg.InformTimeout();
    }
    if (m_SentClosed.test_and_set())
      return;
    EncryptAndSend(std::move(close_msg));

    LogInfo(m_Parent->PrintableName(), " closing connection to ", m_RemoteAddr);
  }

  bool
  Session::SendMessageBuffer(
      ILinkSession::Message_t buf, ILinkSession::CompletionHandler completed, uint16_t priority)
  {
    if (m_State == State::Closed || buf.empty() || buf.size() > MAX_LINK_MSG_SIZE
        || m_TXMsgs.size() >= MaxSendQueueSize)
    {
      if (buf.empty())
        LogWarn("dropping zero-size message to ", m_RemoteAddr);
      if (completed)
        completed(ILinkSession::DeliveryStatus::eDeliveryDropped);
      return false;
    }
    const auto now = m_Parent->Now();
    const auto msgid = m_TXID++;

    m_TXMsgs.emplace(msgid, OutboundMessage{msgid, std::move(buf), now, completed, priority});
    m_ToHash.emplace(msgid);
    m_Parent->TriggerHashing(shared_from_this());
    return true;
  }

  ILinkLayer*
  Session::GetLinkLayer() const
  {
    return m_Parent;
  }

  void
  Session::TriggerHashGen()
  {
    std::vector<OutboundMessage> msgs;
    for (auto msgid : m_ToHash)
    {
      if (auto itr = m_TXMsgs.find(msgid); itr != m_TXMsgs.end())
        msgs.emplace_back(itr->second);
    }

    log::trace(logcat, "hash {} outbound messages", msgs.size());

    m_ToHash.clear();
    if (msgs.empty())
      return;

    m_Parent->hasher()->async_hash_many(weak_from_this(), std::move(msgs));
  }

  void
  Session::RecvHashed(const OutboundMessage& msg)
  {
    log::trace(logcat, "got message {} ready to send to {}", msg.m_MsgID, m_RemoteAddr);
    HandleGeneratedHash(msg);
  }

  void
  Session::HandleGeneratedHash(const OutboundMessage& m)
  {
    uint64_t msgid = m.m_MsgID;
    auto itr = m_TXMsgs.find(msgid);
    if (itr == m_TXMsgs.end())
      return;
    auto& msg = itr->second;
    msg.m_Digest = m.m_Digest;
    auto bufsz = msg.size();
    auto now = m_Parent->Now();
    EncryptAndSend(msg.XMIT());
    if (bufsz > FragmentSize)
    {
      msg.FlushUnAcked([this](ILinkSession::Packet_t pkt) { EncryptAndSend(std::move(pkt)); }, now);
    }
    else
    {
      msg.m_LastFlush = now;
    }
    m_Stats.totalInFlightTX++;
    log::debug(
        logcat, "send message {} to {} hash={} {} bytes", msgid, m_RemoteAddr, msg.m_Digest, bufsz);
  }

  void
  Session::VerifiedMessage(uint64_t msgid)
  {
    log::debug(logcat, "got verified message {} from {}", msgid, m_RemoteAddr);
    if (m_RXMsgs.count(msgid))
      HandleRecvMsgCompleted(m_RXMsgs[msgid]);
    if (auto itr = m_PendingHash.find(msgid); itr != m_PendingHash.end())
      m_PendingHash.erase(itr);
  }

  void
  Session::DropMessage(uint64_t msgid)
  {
    if (auto itr = m_RXMsgs.find(msgid); itr != m_RXMsgs.end())
      m_RXMsgs.erase(itr);
    if (auto itr = m_PendingHash.find(msgid); itr != m_PendingHash.end())
      m_PendingHash.erase(itr);
  }

  void
  Session::SendMACK()
  {
    // send multi acks
    while (not m_SendMACKs.empty())
    {
      const auto sz = m_SendMACKs.size();
      const auto max = Session::MaxACKSInMACK;
      auto numAcks = std::min(sz, max);
      auto mack = CreatePacket(Command::eMACK, 1 + (numAcks * sizeof(uint64_t)));
      mack[PacketOverhead + CommandOverhead] = byte_t{static_cast<byte_t>(numAcks)};
      byte_t* ptr = mack.data() + 3 + PacketOverhead;
      log::debug(logcat, "Send {} macks to {}", numAcks, m_RemoteAddr);
      const auto& itr = m_SendMACKs.top();
      while (numAcks > 0)
      {
        oxenc::write_host_as_big(itr, ptr);
        m_SendMACKs.pop();
        numAcks--;
        ptr += sizeof(uint64_t);
      }
      EncryptAndSend(std::move(mack));
    }
  }

  void
  Session::TriggerPump()
  {
    m_Parent->TriggerPump();
  }

  void
  Session::Pump()
  {
    const auto now = m_Parent->Now();
    if (m_State == State::Ready || m_State == State::LinkIntro)
    {
      if (ShouldPing())
        SendKeepAlive();
      for (auto& [id, msg] : m_RXMsgs)
      {
        if (msg.ShouldSendACKS(now))
        {
          msg.SendACKS([this](ILinkSession::Packet_t pkt) { EncryptAndSend(std::move(pkt)); }, now);
        }
      }
    }
    std::priority_queue<
        OutboundMessage*,
        std::vector<OutboundMessage*>,
        ComparePtr<OutboundMessage*, std::greater<>>>
        to_resend;
    for (auto& [id, msg] : m_TXMsgs)
    {
      if (msg.ShouldFlush(now))
        to_resend.push(&msg);
    }
    while (not to_resend.empty())
    {
      auto* msg = to_resend.top();
      to_resend.pop();
      msg->FlushUnAcked(
          [this](ILinkSession::Packet_t pkt) { EncryptAndSend(std::move(pkt)); }, now, true);
    }

    if (not m_EncryptNext.empty())
    {
      auto self = weak_from_this();
      for (auto& msg : m_EncryptNext)
        m_Parent->Router()->linkWorker()->Encrypt(self, std::move(msg));
      m_EncryptNext.clear();
    }

    if (not m_DecryptNext.empty())
    {
      auto self = weak_from_this();
      for (auto& msg : m_DecryptNext)
        m_Parent->Router()->linkWorker()->Decrypt(self, std::move(msg));
      m_DecryptNext.clear();
    }
  }

  bool
  Session::GotRenegLIM(const LinkIntroMessage* lim)
  {
    if (not lim->Verify())
    {
      LogError("Regen LIM verify failure from ", m_RemoteAddr);
      return false;
    }
    LogDebug("renegotiate session on ", m_RemoteAddr);
    return m_Parent->SessionRenegotiate(lim->rc, m_RemoteRC);
  }

  bool
  Session::RenegotiateSession()
  {
    SendOurLIM();
    return true;
  }

  bool
  Session::ShouldPing() const
  {
    if (m_State == State::Ready)
    {
      const auto now = m_Parent->Now();
      return now - llarp_time_t{m_LastTX.load(std::memory_order_relaxed)} > PingInterval;
    }
    return false;
  }

  SessionStats
  Session::GetSessionStats() const
  {
    // TODO: thread safety
    return m_Stats;
  }

  bool
  Session::TimedOut(llarp_time_t now) const
  {
    if (m_State == State::Closed)
      return true;
    if (m_State == State::Ready)
    {
      return now > m_LastRX
          && now - m_LastRX
          > (m_Inbound and not m_RemoteRC.IsPublicRouter() ? DefaultLinkSessionLifetime
                                                           : SessionAliveTimeout);
    }
    return now - m_CreatedAt >= LinkLayerConnectTimeout;
  }

  bool
  Session::ShouldResetRates(llarp_time_t now) const
  {
    return now >= m_ResetRatesAt;
  }

  void
  Session::ResetRates()
  {
    m_Stats.currentRateTX = m_TXRate.exchange(0, std::memory_order_relaxed);
    m_Stats.currentRateRX = m_RXRate;
    m_RXRate = 0;
  }

  void
  Session::Tick(llarp_time_t now)
  {
    auto keepalive = weak_from_this().lock();
    if (ShouldResetRates(now))
    {
      ResetRates();
      m_ResetRatesAt = now + 1s;
    }
    bool need_pump = ShouldPing();
    bool close_dead_session = false;
    std::vector<OutboundMessage> timed_out;
    // Detach timed-out outbound messages before notifying callbacks so reentrant handlers
    // (e.g., Close()) cannot invalidate m_TXMsgs iterators or destroy a message mid-callback
    {
      auto itr = m_TXMsgs.begin();
      while (itr != m_TXMsgs.end())
      {
        if (itr->second.IsTimedOut(now))
        {
          m_Stats.totalDroppedTX++;
          if (not IsZero(itr->second.m_Digest) && m_Stats.totalInFlightTX > 0)
            m_Stats.totalInFlightTX--;
          m_ToHash.erase(itr->first);
          LogTrace("Dropped unacked packet to ", m_RemoteAddr);
          timed_out.emplace_back(std::move(itr->second));
          itr = m_TXMsgs.erase(itr);
          ++m_ConsecutiveTXTimeouts;
          if (m_State == State::Ready && m_ConsecutiveTXTimeouts >= MaxConsecutiveTXTimeouts
              && now > m_LastRX && (now - m_LastRX) >= DeliveryTimeout * 2)
          {
            close_dead_session = true;
          }
        }
        else
        {
          if (itr->second.ShouldFlush(now))
            need_pump = true;
          ++itr;
        }
      }
    }
    for (auto& msg : timed_out)
    {
      msg.InformTimeout();
    }
    if (m_State == State::Closed)
    {
      return;
    }
    if (close_dead_session)
    {
      LogWarn(
          m_Parent->PrintableName(),
          " closing unresponsive session to ",
          m_RemoteAddr,
          " after ",
          m_ConsecutiveTXTimeouts,
          " consecutive TX timeouts with no RX");
      Close();
      TriggerPump();
      return;
    }
    {
      // remove pending inbound messages that timed out
      auto itr = m_RXMsgs.begin();
      while (itr != m_RXMsgs.end())
      {
        if (itr->second.IsTimedOut(now))
        {
          m_ReplayFilter.emplace(itr->first, now);
          itr = m_RXMsgs.erase(itr);
        }
        else
        {
          if (itr->second.ShouldSendACKS(now))
            need_pump = true;
          ++itr;
        }
      }
    }
    if (need_pump)
      TriggerPump();
    {
      // decay replay window
      auto itr = m_ReplayFilter.begin();
      while (itr != m_ReplayFilter.end())
      {
        if (itr->second + ReplayWindow <= now)
        {
          itr = m_ReplayFilter.erase(itr);
        }
        else
          ++itr;
      }
    }
  }

  static constexpr size_t INTROSIZE = PubKey::SIZE + PubKey::SIZE + TUNNONCESIZE + Signature::SIZE;
  using Introduction = AlignedBuffer<INTROSIZE>;

  void
  Session::GenerateAndSendIntro()
  {
    TunnelNonce N;
    Randomize(N);
    {
      ILinkSession::Packet_t req(INTROSIZE + PacketOverhead);
      const auto pk = m_Parent->GetOurRC().pubkey;
      const auto e_pk = m_Parent->RouterEncryptionSecret().toPublic();
      auto itr = req.data() + PacketOverhead;
      std::ranges::copy(pk, itr);
      itr += pk.size();
      std::ranges::copy(e_pk, itr);
      itr += e_pk.size();
      std::ranges::copy(N, itr);
      Signature Z;
      std::span<byte_t> signbuf(req.data() + PacketOverhead, INTROSIZE - Signature::SIZE);
      m_Parent->Sign(Z, signbuf);
      std::ranges::copy(Z, req.data() + PacketOverhead + (INTROSIZE - Signature::SIZE));
      CryptoManager::instance()->randbytes(req.data() + HMACSIZE, TUNNONCESIZE);
      EncryptAndSend(std::move(req));
    }
    m_State = State::Introduction;
    if (not CryptoManager::instance()->transport_dh_client(
            m_SessionKey, m_ChosenAI.pubkey, m_Parent->RouterEncryptionSecret(), N))
    {
      LogError("failed to transport_dh_client on outbound session to ", m_RemoteAddr);
      return;
    }
    LogTrace("sent intro to ", m_RemoteAddr);
  }

  void
  Session::HandleCreateSessionRequest(Packet_t pkt)
  {
    if (not DecryptMessageInPlace(pkt))
    {
      LogError(m_Parent->PrintableName(), " failed to decrypt session request from ", m_RemoteAddr);
      return;
    }
    if (pkt.size() < token.size() + PacketOverhead)
    {
      LogError(
          m_Parent->PrintableName(),
          " bad session request size, ",
          pkt.size(),
          " < ",
          token.size() + PacketOverhead,
          " from ",
          m_RemoteAddr);
      return;
    }
    const auto begin = pkt.data() + PacketOverhead;
    if (not std::ranges::equal(std::span{begin, token.size()}, token))
    {
      LogError(m_Parent->PrintableName(), " token mismatch from ", m_RemoteAddr);
      return;
    }
    m_LastRX = m_Parent->Now();
    m_State = State::LinkIntro;
    SendOurLIM();
  }

  void
  Session::HandleGotIntro(Packet_t pkt)
  {
    if (pkt.size() < (INTROSIZE + PacketOverhead))
    {
      LogWarn(m_Parent->PrintableName(), " intro too small from ", m_RemoteAddr);
      return;
    }
    byte_t* ptr = pkt.data() + PacketOverhead;
    TunnelNonce N;
    std::ranges::copy(std::span{ptr, PubKey::SIZE}, m_ExpectedIdent.data());
    ptr += PubKey::SIZE;
    std::ranges::copy(std::span{ptr, PubKey::SIZE}, m_RemoteOnionKey.data());
    ptr += PubKey::SIZE;
    std::ranges::copy(std::span{ptr, TUNNONCESIZE}, N.data());
    ptr += TUNNONCESIZE;
    Signature Z;
    std::ranges::copy(std::span{ptr, Z.size()}, Z.data());
    const std::span<const byte_t> verifybuf(
        pkt.data() + PacketOverhead, INTROSIZE - Signature::SIZE);
    if (!CryptoManager::instance()->verify(m_ExpectedIdent, verifybuf, Z))
    {
      LogError(m_Parent->PrintableName(), " intro verify failed from ", m_RemoteAddr);
      return;
    }
    const PubKey pk = m_Parent->TransportSecretKey().toPublic();
    LogDebug("got intro: remote-pk=", m_RemoteOnionKey.ToHex(), " N=", N, " local-pk=", pk.ToHex());
    if (not CryptoManager::instance()->transport_dh_server(
            m_SessionKey, m_RemoteOnionKey, m_Parent->TransportSecretKey(), N))
    {
      LogError("failed to transport_dh_server on inbound intro from ", m_RemoteAddr);
      return;
    }
    Packet_t reply(token.size() + PacketOverhead);
    // random nonce
    CryptoManager::instance()->randbytes(reply.data() + HMACSIZE, TUNNONCESIZE);
    // set token
    std::ranges::copy(token, reply.data() + PacketOverhead);
    m_LastRX = m_Parent->Now();
    EncryptAndSend(std::move(reply));
    LogDebug("sent intro ack to ", m_RemoteAddr);
    m_State = State::Introduction;
  }

  void
  Session::HandleGotIntroAck(Packet_t pkt)
  {
    if (pkt.size() < (token.size() + PacketOverhead))
    {
      LogError(
          m_Parent->PrintableName(),
          " bad intro ack size ",
          pkt.size(),
          " < ",
          token.size() + PacketOverhead,
          " from ",
          m_RemoteAddr);
      return;
    }
    Packet_t reply(token.size() + PacketOverhead);
    if (not DecryptMessageInPlace(pkt))
    {
      LogError(m_Parent->PrintableName(), " intro ack decrypt failed from ", m_RemoteAddr);
      return;
    }
    m_LastRX = m_Parent->Now();
    std::ranges::copy(std::span{pkt.data() + PacketOverhead, token.size()}, token.data());
    std::ranges::copy(token, reply.data() + PacketOverhead);
    // random nounce
    CryptoManager::instance()->randbytes(reply.data() + HMACSIZE, TUNNONCESIZE);
    EncryptAndSend(std::move(reply));
    LogDebug("sent session request to ", m_RemoteAddr);
    m_State = State::LinkIntro;
  }

  bool
  Session::DecryptMessageInPlace(Packet_t& pkt)
  {
    if (pkt.size() <= PacketOverhead)
    {
      LogError("packet too small from ", m_RemoteAddr);
      return false;
    }
    const std::span<byte_t> buf(pkt);
    ShortHash H;
    auto curbuf = buf.subspan(SHORTHASHSIZE);
    if (not CryptoManager::instance()->hmac(H.data(), curbuf, m_SessionKey))
    {
      LogError("failed to caclulate keyed hash for ", m_RemoteAddr);
      return false;
    }
    ShortHash expected{};
    std::ranges::copy(buf.first(expected.size()), expected.begin());
    if (H != expected)
    {
      LogDebug(
          m_Parent->PrintableName(),
          " keyed hash mismatch ",
          H,
          " != ",
          expected,
          " from ",
          m_RemoteAddr,
          " state=",
          int(m_State),
          " size=",
          buf.size());
      return false;
    }
    TunnelNonce N{};
    std::ranges::copy(curbuf.first(N.size()), N.begin());
    curbuf = curbuf.subspan(32);
    LogTrace("decrypt: ", curbuf.size(), " bytes from ", m_RemoteAddr);
    return CryptoManager::instance()->xchacha20(curbuf, m_SessionKey, N);
  }

  void
  Session::Start()
  {
    if (m_Inbound)
      return;
    GenerateAndSendIntro();
  }

  void
  Session::HandleSessionData(Packet_t pkt)
  {
    m_DecryptNext.emplace_back(std::move(pkt));
    TriggerPump();
  }

  void
  Session::HandlePlaintext()
  {
    auto keepalive = weak_from_this().lock();
    if (m_PlaintextEmpty.test_and_set())
      return;
    util::descending_priority_queue<PlaintextEvent_t> queue{};
    while (auto maybe = m_PlaintextRecv.tryPopFront())
    {
      queue.emplace(std::move(*maybe));
    }
    while (not queue.empty())
    {
      if (m_State == State::Closed)
        break;
      const auto& [seq, result] = queue.top();

      log::debug(logcat, "Command {} from {}", int(result[PacketOverhead + 1]), m_RemoteAddr);
      switch (result[PacketOverhead + 1])
      {
        case Command::eXMIT:
          HandleXMIT(result);
          m_LastRX = m_Parent->Now();
          m_ConsecutiveTXTimeouts = 0;
          break;
        case Command::eDATA:
          HandleDATA(result);
          m_LastRX = m_Parent->Now();
          m_ConsecutiveTXTimeouts = 0;
          break;
        case Command::eACKS:
          HandleACKS(result);
          m_LastRX = m_Parent->Now();
          m_ConsecutiveTXTimeouts = 0;
          break;
        case Command::ePING:
          HandlePING(result);
          m_LastRX = m_Parent->Now();
          m_ConsecutiveTXTimeouts = 0;
          break;
        case Command::eNACK:
          HandleNACK(result);
          m_LastRX = m_Parent->Now();
          m_ConsecutiveTXTimeouts = 0;
          break;
        case Command::eCLOS:
          HandleCLOS(result);
          m_LastRX = m_Parent->Now();
          m_ConsecutiveTXTimeouts = 0;
          break;
        case Command::eMACK:
          HandleMACK(result);
          m_LastRX = m_Parent->Now();
          m_ConsecutiveTXTimeouts = 0;
          break;
        default:
          LogError("invalid command ", int(result[PacketOverhead + 1]), " from ", m_RemoteAddr);
      }
      queue.pop();
    }
    if (m_State != State::Closed)
      SendMACK();
    m_Parent->WakeupPlaintext();
  }

  void
  Session::HandleMACK(const Packet_t& data)
  {
    auto keepalive = weak_from_this().lock();
    if (data.size() < (3 + PacketOverhead))
    {
      LogError("impossibly short mack from ", m_RemoteAddr);
      return;
    }
    byte_t numAcks = data[CommandOverhead + PacketOverhead];
    if (data.size() < 1 + CommandOverhead + PacketOverhead + (numAcks * sizeof(uint64_t)))
    {
      LogError("short mack from ", m_RemoteAddr);
      return;
    }
    LogTrace("got ", int(numAcks), " mack from ", m_RemoteAddr);
    std::vector<OutboundMessage> completed;
    const auto* ptr = data.data() + CommandOverhead + PacketOverhead + 1;
    while (numAcks > 0)
    {
      auto acked = oxenc::load_big_to_host<uint64_t>(ptr);
      LogTrace("mack containing txid=", acked, " from ", m_RemoteAddr);
      auto itr = m_TXMsgs.find(acked);
      if (itr != m_TXMsgs.end())
      {
        m_Stats.totalAckedTX++;
        if (not IsZero(itr->second.m_Digest) && m_Stats.totalInFlightTX > 0)
          m_Stats.totalInFlightTX--;
        m_ToHash.erase(itr->first);
        completed.emplace_back(std::move(itr->second));
        m_TXMsgs.erase(itr);
      }
      else
      {
        LogTrace("ignored mack for txid=", acked, " from ", m_RemoteAddr);
      }
      ptr += sizeof(uint64_t);
      numAcks--;
    }
    for (auto& msg : completed)
    {
      msg.Completed();
    }
  }

  void
  Session::HandleNACK(const Packet_t& data)
  {
    if (data.size() < (CommandOverhead + sizeof(uint64_t) + PacketOverhead))
    {
      LogError("short nack from ", m_RemoteAddr);
      return;
    }
    auto txid = oxenc::load_big_to_host<uint64_t>(data.data() + CommandOverhead + PacketOverhead);
    LogTrace("got nack on ", txid, " from ", m_RemoteAddr);
    const auto now = m_Parent->Now();
    auto itr = m_TXMsgs.find(txid);
    if (itr != m_TXMsgs.end() && itr->second.ShouldRespondToNACK(now))
    {
      itr->second.m_LastNACK = now;
      EncryptAndSend(itr->second.XMIT());
      if (itr->second.size() > FragmentSize)
        itr->second.FlushUnAcked(
            [this](ILinkSession::Packet_t pkt) { EncryptAndSend(std::move(pkt)); }, now);
      else
        itr->second.m_LastFlush = now;
    }
  }

  void
  Session::HandleXMIT(const Packet_t& data)
  {
    static constexpr size_t XMITOverhead =
        (CommandOverhead + PacketOverhead + sizeof(uint16_t) + sizeof(uint64_t) + SHORTHASHSIZE);
    if (data.size() < XMITOverhead)
    {
      LogError("short XMIT from ", m_RemoteAddr);
      return;
    }
    auto* pos = data.data() + CommandOverhead + PacketOverhead;
    auto sz = oxenc::load_big_to_host<uint16_t>(pos);
    pos += sizeof(sz);
    auto rxid = oxenc::load_big_to_host<uint64_t>(pos);
    pos += sizeof(rxid);
    auto p2 = pos + SHORTHASHSIZE;
    assert(p2 == data.data() + XMITOverhead);
    if (sz == 0 || sz > MAX_LINK_MSG_SIZE)
    {
      LogWarn("dropping XMIT with invalid size ", sz, " from ", m_RemoteAddr);
      return;
    }
    LogTrace("rxid=", rxid, " sz=", sz, " h=", oxenc::to_hex(pos, p2), " from ", m_RemoteAddr);
    {
      // check for replay
      auto itr = m_ReplayFilter.find(rxid);
      if (itr != m_ReplayFilter.end())
      {
        m_SendMACKs.emplace(rxid);
        LogTrace("duplicate rxid=", rxid, " from ", m_RemoteAddr);
        return;
      }
    }
    {
      const auto now = m_Parent->Now();
      auto itr = m_RXMsgs.find(rxid);
      if (itr == m_RXMsgs.end())
      {
        if (m_RXMsgs.size() >= MaxSendQueueSize)
        {
          LogWarn("dropping XMIT rxid=", rxid, " from ", m_RemoteAddr, ": RX queue full");
          return;
        }
        ShortHash h{};
        std::ranges::copy(std::span{pos, h.size()}, h.begin());
        itr = m_RXMsgs.emplace(rxid, InboundMessage{rxid, sz, std::move(h), m_Parent->Now()}).first;
        TriggerPump();

        sz = std::min(sz, uint16_t{FragmentSize});
        if ((data.size() - XMITOverhead) == sz)
        {
          const std::span<const byte_t> buf(data.data() + (data.size() - sz), sz);
          itr->second.HandleData(0, buf, now);
          maybe_queue_verify(itr);
        }
      }
      else
        LogTrace("got duplicate xmit on ", rxid, " from ", m_RemoteAddr);
    }
  }

  void
  Session::HandleDATA(const Packet_t& data)
  {
    if (data.size() < (CommandOverhead + sizeof(uint16_t) + sizeof(uint64_t) + PacketOverhead))
    {
      LogError("short DATA from ", m_RemoteAddr, " ", data.size());
      return;
    }
    auto sz = oxenc::load_big_to_host<uint16_t>(data.data() + CommandOverhead + PacketOverhead);
    auto rxid = oxenc::load_big_to_host<uint64_t>(
        data.data() + CommandOverhead + sizeof(uint16_t) + PacketOverhead);
    auto itr = m_RXMsgs.find(rxid);
    if (itr == m_RXMsgs.end())
    {
      if (m_ReplayFilter.find(rxid) == m_ReplayFilter.end())
      {
        LogTrace("no rxid=", rxid, " for ", m_RemoteAddr);
        auto nack = CreatePacket(Command::eNACK, 8);
        oxenc::write_host_as_big(rxid, nack.data() + PacketOverhead + CommandOverhead);
        EncryptAndSend(std::move(nack));
      }
      else
      {
        LogTrace("replay hit for rxid=", rxid, " for ", m_RemoteAddr);
        m_SendMACKs.emplace(rxid);
      }
      return;
    }

    {
      const std::span<const byte_t> buf(
          data.data() + PacketOverhead + 12, data.size() - (PacketOverhead + 12));
      itr->second.HandleData(sz, buf, m_Parent->Now());
    }
    maybe_queue_verify(itr);
  }

  void
  Session::HandleRecvMsgCompleted(const InboundMessage& msg)
  {
    const auto rxid = msg.m_MsgID;
    if (m_ReplayFilter.emplace(rxid, m_Parent->Now()).second)
    {
      m_Parent->HandleMessage(this, msg.m_Data);
      m_SendMACKs.emplace(rxid);
    }
    m_RXMsgs.erase(rxid);
  }

  void
  Session::HandleACKS(const Packet_t& data)
  {
    auto keepalive = weak_from_this().lock();
    if (data.size() < (11 + PacketOverhead))
    {
      LogError("short ACKS from ", m_RemoteAddr);
      return;
    }
    const auto now = m_Parent->Now();
    auto txid = oxenc::load_big_to_host<uint64_t>(data.data() + 2 + PacketOverhead);
    auto itr = m_TXMsgs.find(txid);
    if (itr == m_TXMsgs.end())
    {
      LogTrace("no txid=", txid, " for ", m_RemoteAddr);
      return;
    }
    const bool first_ack = not itr->second.m_ReceivedACK;
    itr->second.Ack(data[10 + PacketOverhead]);

    if (itr->second.IsTransmitted())
    {
      LogDebug("sent message ", itr->first, " to ", m_RemoteAddr);
      m_Stats.totalAckedTX++;
      if (not IsZero(itr->second.m_Digest) && m_Stats.totalInFlightTX > 0)
        m_Stats.totalInFlightTX--;
      m_ToHash.erase(itr->first);
      auto msg = std::move(itr->second);
      m_TXMsgs.erase(itr);
      msg.Completed();
    }
    else if (first_ack || itr->second.ShouldFlush(now))
    {
      itr->second.FlushUnAcked(
          [this](ILinkSession::Packet_t pkt) { EncryptAndSend(std::move(pkt)); }, now, true);
    }
  }

  void
  Session::HandleCLOS(const Packet_t&)
  {
    LogInfo("remote closed by ", m_RemoteAddr);
    Close();
  }

  void
  Session::HandlePING(const Packet_t&)
  {}

  bool
  Session::SendKeepAlive()
  {
    if (m_State == State::Ready)
    {
      EncryptAndSend(CreatePacket(Command::ePING, 0));
      return true;
    }
    return false;
  }

  bool
  Session::IsEstablished() const
  {
    return m_State == State::Ready || m_State == State::LinkIntro;
  }

  bool
  Session::Recv_LL(ILinkSession::Packet_t data)
  {
    m_RXRate += data.size();
    log::debug(
        logcat,
        "session to {} got {} bytes state={}",
        m_RemoteAddr,
        data.size(),
        StateToString(m_State));
    // TODO: differentiate between good and bad RX packets here
    m_Stats.totalPacketsRX++;
    switch (m_State)
    {
      case State::Initial:
        if (m_Inbound)
        {
          // initial data
          // enter introduction phase
          if (DecryptMessageInPlace(data))
          {
            HandleGotIntro(std::move(data));
          }
          else
          {
            LogDebug("bad intro from ", m_RemoteAddr);
            return false;
          }
        }
        break;
      case State::Introduction:
        if (m_Inbound)
        {
          // we are replying to an intro ack
          HandleCreateSessionRequest(std::move(data));
        }
        else
        {
          // we got an intro ack
          // send a session request
          HandleGotIntroAck(std::move(data));
        }
        break;
      case State::LinkIntro:
      default:
        HandleSessionData(std::move(data));
        break;
    }
    return true;
  }

  std::string
  Session::StateToString(State state)
  {
    switch (state)
    {
      case State::Initial:
        return "Initial";
      case State::Introduction:
        return "Introduction";
      case State::LinkIntro:
        return "LinkIntro";
      case State::Ready:
        return "Ready";
      case State::Closed:
        return "Close";
      default:
        return "Invalid";
    }
  }

  template <typename Iter_t>
  void
  Session::maybe_queue_verify(Iter_t itr)
  {
    if (itr->second.IsCompleted())
    {
      if (m_PendingHash.emplace(itr->first).second)
      {
        log::debug(logcat, "message {} is completed", itr->first);
        m_Parent->hasher()->async_verify_hash(itr->second, weak_from_this());
      }
    }
    else
      log::debug(logcat, "message {} is not completed", itr->first);
  }
}  // namespace llarp::iwp
