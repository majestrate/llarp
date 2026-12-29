#include <llarp/util/alloc.h>
#include <llarp/iwp/session.hpp>
#include <algorithm>
#include <llarp/iwp/linklayer.hpp>
#include <llarp/iwp/worker.hpp>
#include <llarp/messages/link_intro.hpp>
#include <llarp/serialize.hpp>

#include <llarp/util/compare_ptr.hpp>
#include <llarp/util/logging.hpp>
#include <llarp/router/abstractrouter.hpp>
#include <llarp/router/i_outbound_message_handler.hpp>
#include <llarp/crypto/crypto.hpp>
#include <llarp/util/mem.hpp>
#include <array>
#include <cstring>
#include <queue>
#include <utility>

namespace llarp::iwp
{
  static auto logcat = log::Cat("iwp");

  namespace
  {
    void
    FillRandomBytes(byte_t* dst, size_t len)
    {
      static constexpr size_t PoolSize = 4096;
      struct RandomPool
      {
        std::array<byte_t, PoolSize> buf{};
        size_t pos = PoolSize;
      };
      thread_local RandomPool pool;
      if (len > PoolSize / 2)
      {
        CryptoManager::instance()->randbytes(dst, len);
        return;
      }
      if (pool.pos + len > PoolSize)
      {
        CryptoManager::instance()->randbytes(pool.buf.data(), PoolSize);
        pool.pos = 0;
      }
      std::memcpy(dst, pool.buf.data() + pool.pos, len);
      pool.pos += len;
    }
  }  // namespace

  ILinkSession::Packet_t
  CreatePacket(Command cmd, size_t plainsize, size_t minpad, size_t variance)
  {
    size_t pad = 0;
    if (minpad > 0)
    {
      pad = minpad;
      if (variance > 0)
      {
        uint32_t r = 0;
        FillRandomBytes(reinterpret_cast<byte_t*>(&r), sizeof(r));
        pad += static_cast<size_t>(r) % variance;
      }
    }
    ILinkSession::Packet_t pkt(PacketOverhead + plainsize + pad + CommandOverhead);
    // randomize pad
    if (pad)
    {
      FillRandomBytes(pkt.data() + PacketOverhead + CommandOverhead + plainsize, pad);
    }
    // randomize nounce
    FillRandomBytes(pkt.data() + HMACSIZE, TUNNONCESIZE);
    pkt[PacketOverhead] = llarp::constants::proto_version;
    pkt[PacketOverhead + 1] = cmd;
    return pkt;
  }

  constexpr size_t PlaintextQueueSize = 2048;

  Session::Session(LinkLayer* p, const RouterContact& rc, const AddressInfo& ai)
      : m_Parent(p)
      , m_CreatedAt{p->Now()}
      , m_LastTX{m_CreatedAt.count()}
      , m_State{State::Initial}
      , m_PlaintextRecv{PlaintextQueueSize}
      , m_ChosenAI(ai)
      , m_RemoteRC(rc)
      , m_DeferredTX{DeferredTXQueueSize}
      , m_RemoteAddr{ai}
      , m_Inbound{false}
  {
    Zero(token);
    m_PlaintextEmpty.test_and_set();
    m_LimState = LimState::Outbound;
    {
      ShortHash h{};
      MemWipe wipe{&h};
      CryptoManager::instance()->shorthash(h, std::span<const byte_t>{rc.pubkey});
      m_SessionKey = h.data();
    }
  }

  Session::Session(LinkLayer* p, const SockAddr& from)
      : m_Parent(p)
      , m_CreatedAt{p->Now()}
      , m_LastTX{m_CreatedAt.count()}
      , m_State{State::Initial}
      , m_PlaintextRecv{PlaintextQueueSize}
      , m_DeferredTX{DeferredTXQueueSize}
      , m_RemoteAddr{from}
      , m_Inbound{true}
  {
    Randomize(token);
    m_PlaintextEmpty.test_and_set();
    m_LimState = LimState::Inbound;
    const PubKey pk = m_Parent->Events().GetOurRC().pubkey;
    {
      ShortHash h{};
      MemWipe wipe{&h};
      CryptoManager::instance()->shorthash(h, std::span<const byte_t>{pk});
      m_SessionKey = h.data();
    }
  }

  runtime::Task<bool>
  Session::HandleLIM(const LinkIntroMessage& msg)
  {
    auto self = shared_from_this();
    auto& linkActor = m_Parent->actor();
    if (not co_await linkActor.schedule())
      co_return false;
    switch (m_LimState)
    {
      case LimState::Inbound:
        linkActor.dispatch([self, msg] { return self->HandleInboundLIM(msg); });
        break;
      case LimState::Outbound:
        linkActor.dispatch([self, msg] { return self->HandleOutboundLIM(msg); });
        break;
      case LimState::Reneg:
        linkActor.dispatch([self, msg] { return self->HandleRenegLIM(msg); });
        break;
    }
    co_return true;
  }

  runtime::Task<bool>
  Session::SendMany_LL(std::span<const std::span<const byte_t>> pkts)
  {
    if (pkts.empty())
      co_return true;
    size_t total_bytes = 0;
    for (const auto& pkt : pkts)
      total_bytes += pkt.size();
    log::debug(logcat, "send {} packets ({} bytes) to {}", pkts.size(), total_bytes, m_RemoteAddr);
    if (not co_await m_Parent->SendManyTo_LL(m_RemoteAddr, pkts))
      co_return false;
    m_LastTX.store(time_now_ms().count(), std::memory_order_relaxed);
    m_TXRate.fetch_add(total_bytes, std::memory_order_relaxed);
    co_return true;
  }

  runtime::Task<void>
  Session::HandleInboundLIM(LinkIntroMessage msg)
  {
    auto self = shared_from_this();
    const bool valid = co_await msg.Verify(m_Parent->Worker());
    if (not co_await m_Parent->actor().schedule())
      co_return;
    if (m_State == State::Closed)
      co_return;
    if (not valid)
    {
      log::error(logcat, "Inbound LIM verify Error from {}", m_RemoteAddr);
      co_await Close();
      co_return;
    }

    if (msg.rc.pubkey != m_ExpectedIdent)
    {
      log::error(
          logcat,
          "ident key mismatch from {} {} != {}",
          m_RemoteAddr,
          msg.rc.pubkey,
          m_ExpectedIdent);
      co_await Close();
      co_return;
    }
    m_State = State::Ready;
    m_LimState = LimState::Reneg;
    m_RemoteRC = msg.rc;
    if (not co_await m_Parent->MapAddr(m_RemoteRC.pubkey, this))
    {
      co_await Close();
      co_return;
    }
    co_await m_Parent->Events().OnSessionEstablished(self, true);
  }

  runtime::Task<void>
  Session::HandleOutboundLIM(LinkIntroMessage msg)
  {
    auto self = shared_from_this();
    auto& linkActor = m_Parent->actor();
    const bool valid = co_await msg.Verify(m_Parent->Worker());
    if (not co_await linkActor.schedule())
      co_return;
    if (m_State == State::Closed)
      co_return;
    if (not valid)
    {
      log::error(logcat, "Outbound LIM verify error from {}", m_RemoteAddr);
      co_await Close();
      co_return;
    }
    if (msg.rc.pubkey != m_RemoteRC.pubkey)
    {
      log::error(logcat, "ident key mismatch");
      co_await Close();
      co_return;
    }

    m_RemoteRC = msg.rc;
    m_LimState = LimState::Reneg;
    const auto st = co_await SendOurLIM();
    if (not co_await linkActor.schedule())
      co_return;
    if (m_State == State::Closed)
      co_return;
    if (st == ILinkSession::DeliveryStatus::eDeliverySuccess)
    {
      m_State = State::Ready;
      if (co_await m_Parent->MapAddr(m_RemoteRC.pubkey, this))
        co_await m_Parent->Events().OnSessionEstablished(self, false);
      else
        co_await Close();
    }
    else
    {
      co_await Close();
    }
  }

  runtime::Task<ILinkSession::DeliveryStatus>
  Session::SendOurLIM()
  {
    auto self = shared_from_this();
    LinkIntroMessage msg;
    msg.rc = m_Parent->Events().GetOurRC();
    Randomize(msg.N);
    msg.P = 60000;
    if (not co_await msg.Sign(m_Parent->Events()))
    {
      log::error(logcat, "failed to sign our RC for {}", m_RemoteAddr);
      co_return ILinkSession::DeliveryStatus::eDeliveryDropped;
    }
    if (not co_await m_Parent->actor().schedule())
      co_return ILinkSession::DeliveryStatus::eDeliveryDropped;
    ILinkSession::Message_t data(LinkIntroMessage::MaxSize + PacketOverhead);
    auto storage = std::span<byte_t>(data);
    auto buf = storage;
    try
    {
      serialize::Encode(buf, msg);
    }
    catch (const std::exception& e)
    {
      log::error(logcat, "failed to encode LIM for {}: {}", m_RemoteAddr, e.what());
      co_return ILinkSession::DeliveryStatus::eDeliveryDropped;
    }
    data.resize(llarp::span_consumed(storage, buf).size());
    log::trace(logcat, "sending LIM to {}", m_RemoteAddr);
    co_return co_await SendMessageBuffer(std::move(data), 0);
  }

  runtime::Task<void>
  Session::SendOurLIMDetached()
  {
    auto self = shared_from_this();
    co_await SendOurLIM();
  }

  void
  Session::QueueEncryptPacket(std::span<const byte_t> data, bool highPriority)
  {
    if (m_State == State::LinkIntro or m_State == State::Ready)
    {
      if (data.size() < PacketOverhead + CommandOverhead)
      {
        log::warning(
            logcat,
            "dropping short outbound packet ({} < {}) to {}",
            data.size(),
            PacketOverhead + CommandOverhead,
            m_RemoteAddr);
        return;
      }
      log::debug(
          logcat, "Command {} to {}", static_cast<int>(data[PacketOverhead + 1]), m_RemoteAddr);
    }
    auto& dst = highPriority ? m_EncryptPriorityNext : m_EncryptNext;
    dst.emplace_back(data.begin(), data.end());
  }

  void
  Session::QueueEncryptPacket(Packet_t&& data, bool highPriority)
  {
    if (m_State == State::LinkIntro or m_State == State::Ready)
    {
      if (data.size() < PacketOverhead + CommandOverhead)
      {
        log::warning(
            logcat,
            "dropping short outbound packet ({} < {}) to {}",
            data.size(),
            PacketOverhead + CommandOverhead,
            m_RemoteAddr);
        return;
      }
      log::debug(
          logcat, "Command {} to {}", static_cast<int>(data[PacketOverhead + 1]), m_RemoteAddr);
    }
    auto& dst = highPriority ? m_EncryptPriorityNext : m_EncryptNext;
    dst.emplace_back(std::move(data));
  }

  void
  Session::QueueEncryptBulkMessage(CryptoQueue_t pkts)
  {
    if (pkts.empty())
      return;
    if (m_State == State::LinkIntro or m_State == State::Ready)
    {
      std::erase_if(pkts, [this](const Packet_t& pkt) {
        if (pkt.size() < PacketOverhead + CommandOverhead)
        {
          log::warning(
              logcat,
              "dropping short outbound packet ({} < {}) to {}",
              pkt.size(),
              PacketOverhead + CommandOverhead,
              m_RemoteAddr);
          return true;
        }
        log::debug(
            logcat, "Command {} to {}", static_cast<int>(pkt[PacketOverhead + 1]), m_RemoteAddr);
        return false;
      });
    }
    if (not pkts.empty())
      m_EncryptBulkMsgs.emplace_back(std::move(pkts));
  }

  runtime::Task<void>
  Session::EncryptAndSend(std::span<const byte_t> data)
  {
    auto keepalive = weak_from_this().lock();
    QueueEncryptPacket(data, true);
    if (not IsEstablished())
    {
      auto pending = std::exchange(m_EncryptPriorityNext, CryptoQueue_t{});
      if (auto* worker = m_Parent->Router()->linkWorker().get())
        worker->Encrypt(weak_from_this(), m_SessionKey, std::move(pending));
    }
    TriggerPump();
    return runtime::make_ready_task();
  }

  runtime::Task<void>
  Session::Close()
  {
    if (m_State == State::Closed)
      co_return;
    auto keepalive = weak_from_this().lock();
    auto close_msg = CreatePacket(Command::eCLOS, 0, 16, 16);
    if (m_State == State::Ready and not m_RemoteRC.pubkey.IsZero())
      m_Parent->UnmapAddr(m_RemoteAddr, m_RemoteRC.pubkey);
    m_State = State::Closed;
    m_ToHash.clear();
    m_EncryptPriorityNext.clear();
    m_EncryptNext.clear();
    m_EncryptBulkMsgs.clear();
    m_PlaintextInOrder.clear();
    m_PlaintextQueue = {};
    // Notify any in-flight outbound messages so callers (e.g., LRCM/LRSM) do not hang until timeout
    auto pending = std::exchange(m_TXMsgs, {});
    UpdateTXBacklog(true);
    for (auto& [id, msg] : pending)
    {
      m_Stats.totalDroppedTX++;
      if (not IsZero(msg.m_Digest) && m_Stats.totalInFlightTX > 0)
        m_Stats.totalInFlightTX--;
      msg.InformTimeout();
    }
    if (m_SentClosed.test_and_set())
      co_return;
    co_await EncryptAndSend(close_msg);

    log::info(logcat, "{} closing connection to {}", m_Parent->PrintableName(), m_RemoteAddr);
  }

  runtime::Task<ILinkSession::DeliveryStatus>
  Session::SendMessageBuffer(ILinkSession::Message_t buf, uint16_t priority)
  {
    const size_t queueLimit =
        (priority > 0) ? (MaxSendQueueSize + MaxPrioritySendQueueHeadroom) : MaxSendQueueSize;
    if (m_State == State::Closed || buf.empty() || buf.size() > MAX_LINK_MSG_SIZE
        || m_TXMsgs.size() >= queueLimit)
    {
      if (buf.empty())
      {
        log::warning(logcat, "dropping zero-size message to {}", m_RemoteAddr);
      }
      else
      {
        m_Stats.totalDroppedTX.fetch_add(1, std::memory_order_relaxed);
        if (m_TXMsgs.size() >= queueLimit)
        {
          MarkBackpressured();
          log::warning(
              logcat,
              "dropping outbound message to {} (tx_queue={} >= limit={}, priority={})",
              m_RemoteAddr,
              m_TXMsgs.size(),
              queueLimit,
              priority);
        }
      }
      co_return ILinkSession::DeliveryStatus::eDeliveryDropped;
    }

    struct SendAwaiter
    {
      Session* session;
      ILinkSession::Message_t buf;
      uint16_t priority;
      ILinkSession::DeliveryWaiter waiter{};

      bool
      await_ready() const noexcept
      {
        return false;
      }

      void
      await_suspend(std::coroutine_handle<> h)
      {
        waiter.handle = h;
        const auto now = session->m_Parent->Now();
        const auto msgid = session->m_TXID++;
        session->m_TXMsgs.emplace(
            msgid, OutboundMessage{msgid, std::move(buf), now, &waiter, priority});
        session->UpdateTXBacklog(false);
        session->m_ToHash.emplace(msgid);
        session->m_Parent->TriggerHashing(session->shared_from_this());
      }

      ILinkSession::DeliveryStatus
      await_resume() const noexcept
      {
        return waiter.status;
      }
    };

    auto self = shared_from_this();
    co_return co_await SendAwaiter{.session = this, .buf = std::move(buf), .priority = priority};
  }

  bool
  Session::QueueMessageBuffer(ILinkSession::Message_t& buf, uint16_t priority)
  {
    const size_t queueLimit =
        (priority > 0) ? (MaxSendQueueSize + MaxPrioritySendQueueHeadroom) : MaxSendQueueSize;
    if (m_State == State::Closed || buf.empty() || buf.size() > MAX_LINK_MSG_SIZE
        || m_TXMsgs.size() >= queueLimit)
    {
      if (buf.empty())
      {
        log::warning(logcat, "dropping zero-size message to {}", m_RemoteAddr);
      }
      else
      {
        m_Stats.totalDroppedTX.fetch_add(1, std::memory_order_relaxed);
        if (m_TXMsgs.size() >= queueLimit)
        {
          MarkBackpressured();
          log::warning(
              logcat,
              "dropping fast-path outbound message to {} (tx_queue={} >= limit={}, priority={})",
              m_RemoteAddr,
              m_TXMsgs.size(),
              queueLimit,
              priority);
        }
      }
      return true;
    }

    const auto now = m_Parent->Now();
    const auto msgid = m_TXID++;
    auto [itr, inserted] =
        m_TXMsgs.emplace(msgid, OutboundMessage{msgid, std::move(buf), now, nullptr, priority});
    if (inserted)
    {
      UpdateTXBacklog(false);
      auto& msg = itr->second;
      CryptoManager::instance()->shorthash(
          msg.m_Digest, std::span<const byte_t>{msg.data(), msg.size()});
      QueueHashedMessage(msg);
      m_HasQueuedTX = true;
    }
    return true;
  }

  void
  Session::FlushQueuedMessages()
  {
    if (m_HasQueuedTX)
    {
      m_HasQueuedTX = false;
      FlushCryptoQueues();
    }
    if (not m_ToHash.empty())
      m_Parent->TriggerHashing(shared_from_this());
  }

  bool
  Session::TryMarkPlaintextQueued()
  {
    return not m_PlaintextQueued.exchange(true, std::memory_order_acq_rel);
  }

  void
  Session::ClearPlaintextQueued()
  {
    m_PlaintextQueued.store(false, std::memory_order_release);
  }

  bool
  Session::HasPendingPlaintext() const noexcept
  {
    return not m_PlaintextEmpty.test(std::memory_order_acquire) or not m_PlaintextRecv.empty()
        or not m_PlaintextInOrder.empty() or not m_PlaintextQueue.empty();
  }

  PubKey
  Session::GetPubKey() const
  {
    return m_RemoteRC.pubkey;
  }

  const SockAddr&
  Session::GetRemoteEndpoint() const
  {
    return m_RemoteAddr;
  }

  RouterContact
  Session::GetRemoteRC() const
  {
    return m_RemoteRC;
  }

  size_t
  Session::SendQueueBacklog() const
  {
    return m_TXBacklog.load(std::memory_order_seq_cst);
  }

  void
  Session::MarkBackpressured() noexcept
  {
    m_Backpressured.store(true, std::memory_order_seq_cst);
  }

  void
  Session::ClearBackpressured() noexcept
  {
    m_Backpressured.store(false, std::memory_order_seq_cst);
  }

  void
  Session::UpdateTXBacklog(bool notifyOnDrain) noexcept
  {
    const size_t cur = m_TXMsgs.size();
    m_TXBacklog.store(cur, std::memory_order_seq_cst);
    if (notifyOnDrain and cur <= LINK_BACKPRESSURE_LOW_WATER
        and m_Backpressured.exchange(false, std::memory_order_seq_cst))
    {
      if (auto* router = m_Parent->Router())
        router->outboundMessageHandler().TriggerPump();
    }
  }

  bool
  Session::IsInbound() const
  {
    return m_Inbound;
  }

  ILinkLayer*
  Session::GetLinkLayer() const
  {
    return m_Parent;
  }

  runtime::Task<void>
  Session::TriggerHashGen()
  {
    if (m_ToHash.empty())
      return runtime::make_ready_task();
    auto* crypto = CryptoManager::instance();
    bool hashed_any = false;
    for (auto msgid : m_ToHash)
    {
      if (auto itr = m_TXMsgs.find(msgid); itr != m_TXMsgs.end())
      {
        auto& msg = itr->second;
        crypto->shorthash(msg.m_Digest, std::span<const byte_t>{msg.data(), msg.size()});
        QueueHashedMessage(msg);
        hashed_any = true;
      }
    }
    m_ToHash.clear();
    if (hashed_any)
      FlushCryptoQueues();
    return runtime::make_ready_task();
  }

  void
  Session::QueueHashedMessage(OutboundMessage& msg)
  {
    const auto bufsz = msg.size();
    const auto now = m_Parent->Now();
    const bool highPriority = (msg.m_ResendPriority > 0);
    if (highPriority)
    {
      QueueEncryptPacket(msg.XMIT(), true);
      if (bufsz > FragmentSize)
      {
        CryptoQueue_t frags;
        frags.reserve((bufsz - 1) / FragmentSize);
        msg.FlushUnAckedInto(frags, now);
        for (auto& pkt : frags)
          QueueEncryptPacket(std::move(pkt), true);
      }
      else
      {
        msg.m_LastFlush = now;
      }
    }
    else
    {
      CryptoQueue_t pkts;
      pkts.reserve(1 + (bufsz > FragmentSize ? (bufsz - 1) / FragmentSize : 0));
      pkts.emplace_back(msg.XMIT());
      if (bufsz > FragmentSize)
      {
        msg.FlushUnAckedInto(pkts, now);
      }
      else
      {
        msg.m_LastFlush = now;
      }
      QueueEncryptBulkMessage(std::move(pkts));
    }
    m_Stats.totalInFlightTX++;
    log::debug(
        logcat,
        "send message {} to {} hash={} {} bytes",
        msg.m_MsgID,
        m_RemoteAddr,
        msg.m_Digest,
        bufsz);
  }

  void
  Session::QueueMACKs()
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
      while (numAcks > 0)
      {
        const auto rxid = m_SendMACKs.top();
        m_SendMACKs.pop();
        llarp::write_host_as_big(rxid, ptr);
        numAcks--;
        ptr += sizeof(uint64_t);
      }
      QueueEncryptPacket(std::move(mack), true);
    }
  }

  runtime::Task<void>
  Session::SendMACK()
  {
    if (not m_SendMACKs.empty())
    {
      QueueMACKs();
      FlushCryptoQueues();
    }
    return runtime::make_ready_task();
  }

  void
  Session::TriggerPump()
  {
    m_Parent->TriggerPump();
  }

  Session::CryptoQueue_t
  Session::TakeBulkCryptoQueue()
  {
    CryptoQueue_t toEncrypt;
    auto bulkMsgs = std::exchange(m_EncryptBulkMsgs, {});
    if (m_EncryptNext.empty() and bulkMsgs.size() == 1)
    {
      toEncrypt = std::move(bulkMsgs[0]);
      return toEncrypt;
    }

    size_t total = m_EncryptNext.size();
    for (const auto& group : bulkMsgs)
      total += group.size();
    toEncrypt.reserve(total);
    for (auto& pkt : m_EncryptNext)
      toEncrypt.emplace_back(std::move(pkt));
    m_EncryptNext.clear();
    // Emit each bulk message's fragments contiguously in TXID order so a shorter follow-up
    // message never overtakes an earlier multi-fragment message on the wire. Inter-flow fairness
    // is already enforced at message granularity upstream by byte-fair DRR, while priority
    // frames bypass bulk traffic via m_EncryptPriorityNext.
    for (auto& group : bulkMsgs)
    {
      for (auto& pkt : group)
        toEncrypt.emplace_back(std::move(pkt));
    }
    return toEncrypt;
  }

  void
  Session::FlushCryptoQueues()
  {
    auto* worker = m_Parent->Router()->linkWorker().get();
    if (not m_EncryptPriorityNext.empty())
    {
      auto toEncryptPriority = std::exchange(m_EncryptPriorityNext, {});
      if (worker)
        worker->Encrypt(weak_from_this(), m_SessionKey, std::move(toEncryptPriority));
    }

    if (not m_EncryptNext.empty() or not m_EncryptBulkMsgs.empty())
    {
      auto toEncrypt = TakeBulkCryptoQueue();
      if (worker and not toEncrypt.empty())
        worker->Encrypt(weak_from_this(), m_SessionKey, std::move(toEncrypt));
    }

    if (not m_DecryptNext.empty())
    {
      auto toDecrypt = std::exchange(m_DecryptNext, {});
      if (worker)
        worker->Decrypt(weak_from_this(), std::move(toDecrypt));
    }
  }

  runtime::Task<void>
  Session::Pump()
  {
    auto keepalive = weak_from_this().lock();
    const auto now = m_Parent->Now();
    static constexpr auto ResendScanInterval = 20ms;
    std::vector<ILinkSession::Packet_t> ackPkts;
    std::vector<ILinkSession::Packet_t> priorityResends;
    std::vector<CryptoQueue_t> bulkResends;
    bool need_ping = false;
    if (m_State == State::Ready || m_State == State::LinkIntro)
    {
      need_ping = ShouldPing();
    }

    if (now >= m_LastResendScan + ResendScanInterval)
    {
      m_LastResendScan = now;
      if (m_State == State::Ready || m_State == State::LinkIntro)
      {
        for (auto& [id, msg] : m_RXMsgs)
        {
          if (msg.ShouldSendACKS(now))
          {
            ackPkts.emplace_back(msg.MakeACKS(now));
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
        CryptoQueue_t resent;
        msg->FlushUnAckedInto(resent, now, true);
        if (not resent.empty())
        {
          m_Stats.totalRetransmitsTX.fetch_add(1, std::memory_order_relaxed);
          if (msg->m_ResendPriority > 0)
          {
            for (auto& pkt : resent)
              priorityResends.emplace_back(std::move(pkt));
          }
          else
          {
            bulkResends.emplace_back(std::move(resent));
          }
        }
      }
    }

    if (need_ping)
    {
      QueueEncryptPacket(CreatePacket(Command::ePING, 0), true);
    }
    for (auto& pkt : ackPkts)
    {
      QueueEncryptPacket(std::move(pkt), true);
    }
    if ((m_State == State::Ready || m_State == State::LinkIntro) && not m_SendMACKs.empty())
    {
      QueueMACKs();
    }
    for (auto& pkt : priorityResends)
    {
      QueueEncryptPacket(std::move(pkt), true);
    }
    for (auto& group : bulkResends)
    {
      QueueEncryptBulkMessage(std::move(group));
    }

    FlushCryptoQueues();
    return runtime::make_ready_task();
  }

  runtime::Task<void>
  Session::HandleRenegLIM(LinkIntroMessage lim)
  {
    auto self = shared_from_this();
    auto& linkActor = m_Parent->actor();
    const bool valid = co_await lim.Verify(m_Parent->Worker());
    if (not co_await linkActor.schedule())
      co_return;
    if (m_State != State::Ready)
      co_return;
    if (not valid)
    {
      log::error(logcat, "Regen LIM verify failure from {}", m_RemoteAddr);
      co_await Close();
      co_return;
    }
    if (lim.rc.pubkey != m_RemoteRC.pubkey)
    {
      log::error(
          logcat,
          "Reneg LIM ident key mismatch from {} {} != {}",
          m_RemoteAddr,
          lim.rc.pubkey,
          m_RemoteRC.pubkey);
      co_await Close();
      co_return;
    }
    log::debug(logcat, "renegotiate session on {}", m_RemoteAddr);
    co_await m_Parent->Events().OnSessionRenegotiate(lim.rc, m_RemoteRC);
  }

  runtime::Task<bool>
  Session::RenegotiateSession()
  {
    m_Parent->actor().dispatch([self = shared_from_this()] { return self->SendOurLIMDetached(); });
    co_return true;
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
    return m_Stats.Snapshot();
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
    m_Stats.currentRateTX.store(
        m_TXRate.exchange(0, std::memory_order_relaxed), std::memory_order_relaxed);
    m_Stats.currentRateRX.store(m_RXRate, std::memory_order_relaxed);
    m_RXRate = 0;
    const auto dropTX = m_Stats.totalDroppedTX.load(std::memory_order_relaxed);
    const auto dropRX = m_Stats.totalDroppedRX.load(std::memory_order_relaxed);
    const auto retxTX = m_Stats.totalRetransmitsTX.load(std::memory_order_relaxed);
    if (dropTX != m_LastLoggedDroppedTX or dropRX != m_LastLoggedDroppedRX
        or retxTX != m_LastLoggedRetransmitsTX)
    {
      m_LastLoggedDroppedTX = dropTX;
      m_LastLoggedDroppedRX = dropRX;
      m_LastLoggedRetransmitsTX = retxTX;
      log::info(
          logcat,
          "[IWP_STATS] peer={} drop_tx={} drop_rx={} retx_tx={}",
          m_RemoteAddr,
          dropTX,
          dropRX,
          retxTX);
    }
  }

  runtime::Task<void>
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
          log::trace(logcat, "Dropped unacked packet to {}", m_RemoteAddr);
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
      if (not timed_out.empty())
        UpdateTXBacklog(true);
    }
    for (auto& msg : timed_out)
    {
      msg.InformTimeout();
    }
    if (m_State == State::Closed)
    {
      co_return;
    }
    if (close_dead_session)
    {
      log::warning(
          logcat,
          "{} closing unresponsive session to {} after {} consecutive TX timeouts with no RX",
          m_Parent->PrintableName(),
          m_RemoteAddr,
          m_ConsecutiveTXTimeouts);
      co_await Close();
      TriggerPump();
      co_return;
    }
    {
      // remove pending inbound messages that timed out
      auto itr = m_RXMsgs.begin();
      while (itr != m_RXMsgs.end())
      {
        if (itr->second.IsTimedOut(now))
        {
          m_ReplayFilter.Insert(itr->first);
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
  }

  static constexpr size_t INTROSIZE = PubKey::SIZE + PubKey::SIZE + TUNNONCESIZE + Signature::SIZE;
  using Introduction = AlignedBuffer<INTROSIZE>;

  runtime::Task<void>
  Session::GenerateAndSendIntro()
  {
    auto self = shared_from_this();
    auto& linkActor = m_Parent->actor();
    TunnelNonce N;
    Randomize(N);
    ILinkSession::Packet_t req(INTROSIZE + PacketOverhead);
    const auto pk = m_Parent->Events().GetOurRC().pubkey;
    const auto e_pk = m_Parent->RouterEncryptionSecret().toPublic();
    auto itr = req.data() + PacketOverhead;
    std::ranges::copy(pk, itr);
    itr += pk.size();
    std::ranges::copy(e_pk, itr);
    itr += e_pk.size();
    std::ranges::copy(N, itr);
    Signature Z;
    const std::span<const byte_t> signbuf(req.data() + PacketOverhead, INTROSIZE - Signature::SIZE);
    if (not co_await m_Parent->Events().SignLinkBuffer(Z, signbuf))
    {
      log::error(logcat, "failed to sign intro for {}", m_RemoteAddr);
      co_return;
    }
    SharedSecret derived_key;
    if (not CryptoManager::instance()->transport_dh_client(
            derived_key, m_ChosenAI.pubkey, m_Parent->RouterEncryptionSecret(), N))
    {
      log::error(logcat, "failed to transport_dh_client on outbound session to {}", m_RemoteAddr);
      co_return;
    }
    if (not co_await linkActor.schedule())
      co_return;
    if (m_State == State::Closed)
      co_return;
    std::ranges::copy(Z, req.data() + PacketOverhead + (INTROSIZE - Signature::SIZE));
    CryptoManager::instance()->randbytes(req.data() + HMACSIZE, TUNNONCESIZE);
    co_await EncryptAndSend(req);
    if (not co_await linkActor.schedule())
      co_return;
    m_State = State::Introduction;
    m_SessionKey = derived_key;
    log::trace(logcat, "sent intro to {}", m_RemoteAddr);
  }

  bool
  Session::HandleCreateSessionRequest(Packet_t pkt)
  {
    if (not DecryptMessageInPlace(pkt))
    {
      log::error(
          logcat,
          "{} failed to decrypt session request from {}",
          m_Parent->PrintableName(),
          m_RemoteAddr);
      return false;
    }
    if (pkt.size() < token.size() + PacketOverhead)
    {
      log::error(
          logcat,
          "{} bad session request size, {} < {} from {}",
          m_Parent->PrintableName(),
          pkt.size(),
          token.size() + PacketOverhead,
          m_RemoteAddr);
      return false;
    }
    const auto begin = pkt.data() + PacketOverhead;
    if (not llarp::ConstTimeEq(token, std::span<const byte_t, 24>{begin, token.size()}))
    {
      log::error(logcat, "{} token mismatch from {}", m_Parent->PrintableName(), m_RemoteAddr);
      return false;
    }
    m_LastRX = m_Parent->Now();
    m_State = State::LinkIntro;
    m_Parent->actor().dispatch([self = shared_from_this()] { return self->SendOurLIMDetached(); });
    return true;
  }

  runtime::Task<bool>
  Session::HandleGotIntro(Packet_t pkt)
  {
    if (pkt.size() < (INTROSIZE + PacketOverhead))
    {
      log::warning(logcat, "{} intro too small from {}", m_Parent->PrintableName(), m_RemoteAddr);
      co_return false;
    }
    const auto now = m_Parent->Now();
    const std::span<const byte_t> introBody(pkt.data() + PacketOverhead, INTROSIZE);
    if (not m_Parent->AllowIntro(m_RemoteAddr, now))
    {
      log::debug(logcat, "{} rate-limiting intro from {}", m_Parent->PrintableName(), m_RemoteAddr);
      co_return false;
    }
    if (m_Parent->IsIntroReplayed(m_RemoteAddr, introBody, now))
    {
      log::debug(
          logcat, "{} dropping replayed intro from {}", m_Parent->PrintableName(), m_RemoteAddr);
      co_return false;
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
      log::error(logcat, "{} intro verify failed from {}", m_Parent->PrintableName(), m_RemoteAddr);
      co_return false;
    }
    if (not m_Parent->RecordIntro(m_RemoteAddr, introBody, now))
    {
      log::debug(
          logcat, "{} dropping replayed intro from {}", m_Parent->PrintableName(), m_RemoteAddr);
      co_return false;
    }
    const PubKey pk = m_Parent->TransportSecretKey().toPublic();
    log::debug(
        logcat,
        "got intro: remote-pk={} N={} local-pk={}",
        m_RemoteOnionKey.ToHex(),
        N,
        pk.ToHex());
    if (not CryptoManager::instance()->transport_dh_server(
            m_SessionKey, m_RemoteOnionKey, m_Parent->TransportSecretKey(), N))
    {
      log::error(logcat, "failed to transport_dh_server on inbound intro from {}", m_RemoteAddr);
      co_return false;
    }
    Packet_t reply(token.size() + PacketOverhead);
    // random nonce
    CryptoManager::instance()->randbytes(reply.data() + HMACSIZE, TUNNONCESIZE);
    // set token
    std::ranges::copy(token, reply.data() + PacketOverhead);
    m_LastRX = m_Parent->Now();
    co_await EncryptAndSend(reply);
    if (not co_await m_Parent->actor().schedule())
      co_return false;
    log::debug(logcat, "sent intro ack to {}", m_RemoteAddr);
    m_State = State::Introduction;
    co_return true;
  }

  runtime::Task<bool>
  Session::HandleGotIntroAck(Packet_t pkt)
  {
    if (pkt.size() < (token.size() + PacketOverhead))
    {
      log::error(
          logcat,
          "{} bad intro ack size {} < {} from {}",
          m_Parent->PrintableName(),
          pkt.size(),
          token.size() + PacketOverhead,
          m_RemoteAddr);
      co_return false;
    }
    Packet_t reply(token.size() + PacketOverhead);
    if (not DecryptMessageInPlace(pkt))
    {
      log::error(
          logcat, "{} intro ack decrypt failed from {}", m_Parent->PrintableName(), m_RemoteAddr);
      co_return false;
    }
    m_LastRX = m_Parent->Now();
    std::ranges::copy(std::span{pkt.data() + PacketOverhead, token.size()}, token.data());
    std::ranges::copy(token, reply.data() + PacketOverhead);
    // random nounce
    CryptoManager::instance()->randbytes(reply.data() + HMACSIZE, TUNNONCESIZE);
    co_await EncryptAndSend(reply);
    if (not co_await m_Parent->actor().schedule())
      co_return false;
    log::debug(logcat, "sent session request to {}", m_RemoteAddr);
    m_State = State::LinkIntro;
    co_return true;
  }

  bool
  Session::DecryptMessageInPlace(Packet_t& pkt)
  {
    return DecryptMessageInPlace(pkt, time_now_ms());
  }

  bool
  Session::DecryptMessageInPlace(Packet_t& pkt, llarp_time_t now)
  {
    // Command packets need version+command after the 64-byte envelope.
    // Handshake packets are larger than that minimum.
    if (pkt.size() < PacketOverhead + CommandOverhead)
    {
      log::error(logcat, "packet too small from {}", m_RemoteAddr);
      return false;
    }
    const std::span<byte_t> buf(pkt);
    ShortHash H;
    auto curbuf = buf.subspan(SHORTHASHSIZE);
    if (not CryptoManager::instance()->hmac(H.data(), curbuf, m_SessionKey))
    {
      log::error(logcat, "failed to caclulate keyed hash for {}", m_RemoteAddr);
      return false;
    }
    ShortHash expected{};
    std::ranges::copy(buf.first(expected.size()), expected.begin());
    if (not llarp::ConstTimeEq(H, expected))
    {
      log::debug(
          logcat,
          "{} keyed hash mismatch {} != {} from {} state={} size={}",
          m_Parent->PrintableName(),
          H,
          expected,
          m_RemoteAddr,
          static_cast<int>(m_State.load(std::memory_order_relaxed)),
          buf.size());
      return false;
    }
    uint64_t h1 = 0;
    uint64_t h2 = 0;
    std::memcpy(&h1, H.data(), sizeof(h1));
    std::memcpy(&h2, H.data() + sizeof(h1), sizeof(h2));
    if (not m_PacketReplayFilter.Insert(h1, h2, now))
    {
      static std::atomic<uint64_t> replays{0};
      const auto n = replays.fetch_add(1, std::memory_order_relaxed) + 1;
      if (n == 1 or (n % 100) == 0)
        log::warning(
            logcat,
            "{} dropping replayed packet from {} (total replays={})",
            m_Parent->PrintableName(),
            m_RemoteAddr,
            n);
      return false;
    }
    TunnelNonce N{};
    std::ranges::copy(curbuf.first(N.size()), N.begin());
    curbuf = curbuf.subspan(32);
    log::trace(logcat, "decrypt: {} bytes from {}", curbuf.size(), m_RemoteAddr);
    return CryptoManager::instance()->xchacha20(curbuf, m_SessionKey, N);
  }

  runtime::Task<void>
  Session::Start()
  {
    if (m_Inbound)
      co_return;
    co_await GenerateAndSendIntro();
  }

  void
  Session::HandleSessionData(Packet_t pkt)
  {
    m_DecryptNext.emplace_back(std::move(pkt));
  }

  void
  Session::RecvEstablished(ILinkSession::Packet_t data)
  {
    m_RXRate += data.size();
    m_Stats.totalPacketsRX++;
    m_DecryptNext.emplace_back(std::move(data));
  }

  runtime::Task<void>
  Session::HandlePlaintext()
  {
    auto keepalive = weak_from_this().lock();
    if (m_PlaintextEmpty.test_and_set())
      return runtime::make_ready_task();
    auto& linkActor = m_Parent->actor();
    static constexpr size_t MaxPlaintextBatch = 64;
    // Drain buffered decrypted packets from m_PlaintextRecv. DecryptWorker shards per session so
    // packets almost always arrive strictly in sequence order; keep them in the O(1) deque
    // m_PlaintextInOrder and spill to m_PlaintextQueue only on out-of-order arrivals while
    // bounding total buffered packets at m_PlaintextRecv.capacity().
    const size_t maxQueueSize = m_PlaintextRecv.capacity();
    for (size_t drained = 0; drained < maxQueueSize; ++drained)
    {
      auto maybe = m_PlaintextRecv.tryPopFront();
      if (not maybe)
        break;
      auto& ev = *maybe;
      if (m_PlaintextQueue.empty()
          and (m_PlaintextInOrder.empty() or ev.seq > m_PlaintextInOrder.back().seq))
      {
        if (m_PlaintextInOrder.size() < maxQueueSize)
        {
          m_PlaintextInOrder.emplace_back(std::move(ev));
          continue;
        }
        m_Stats.totalDroppedRX.fetch_add(1, std::memory_order_relaxed);
        m_Stats.totalDroppedRXPackets.fetch_add(1, std::memory_order_relaxed);
        static std::atomic<uint64_t> drops{0};
        const auto n = drops.fetch_add(1, std::memory_order_relaxed) + 1;
        if (n == 1 or (n % 100) == 0)
          log::warning(
              logcat,
              "plaintext reorder queue full for {}, dropped packet (total drops={})",
              m_RemoteAddr,
              n);
        continue;
      }

      while (not m_PlaintextInOrder.empty())
      {
        auto& front = m_PlaintextInOrder.front();
        m_PlaintextQueue.emplace(front.seq, std::move(front.pkt));
        m_PlaintextInOrder.pop_front();
      }
      if (m_PlaintextQueue.size() < maxQueueSize)
      {
        m_PlaintextQueue.emplace(ev.seq, std::move(ev.pkt));
      }
      else if (auto last = std::prev(m_PlaintextQueue.end()); ev.seq < last->first)
      {
        auto node = m_PlaintextQueue.extract(last);
        node.key() = ev.seq;
        node.mapped() = std::move(ev.pkt);
        m_PlaintextQueue.insert(std::move(node));
        m_Stats.totalDroppedRX.fetch_add(1, std::memory_order_relaxed);
        m_Stats.totalDroppedRXPackets.fetch_add(1, std::memory_order_relaxed);
        static std::atomic<uint64_t> drops{0};
        const auto n = drops.fetch_add(1, std::memory_order_relaxed) + 1;
        if (n == 1 or (n % 100) == 0)
          log::warning(
              logcat,
              "plaintext reorder queue full for {}, evicted newest packet (total drops={})",
              m_RemoteAddr,
              n);
      }
      else
      {
        m_Stats.totalDroppedRX.fetch_add(1, std::memory_order_relaxed);
        m_Stats.totalDroppedRXPackets.fetch_add(1, std::memory_order_relaxed);
        static std::atomic<uint64_t> drops{0};
        const auto n = drops.fetch_add(1, std::memory_order_relaxed) + 1;
        if (n == 1 or (n % 100) == 0)
          log::warning(
              logcat,
              "plaintext reorder queue full for {}, dropped packet (total drops={})",
              m_RemoteAddr,
              n);
      }
    }
    const auto now = m_Parent->Now();
    size_t processed = 0;
    while ((not m_PlaintextInOrder.empty() or not m_PlaintextQueue.empty())
           and processed < MaxPlaintextBatch)
    {
      if (m_State == State::Closed)
        break;
      Packet_t result;
      bool pre_verified = false;
      if (not m_PlaintextInOrder.empty())
      {
        auto& front = m_PlaintextInOrder.front();
        result = std::move(front.pkt);
        pre_verified = front.pre_verified;
        m_PlaintextInOrder.pop_front();
      }
      else
      {
        auto node = m_PlaintextQueue.extract(m_PlaintextQueue.begin());
        result = std::move(node.mapped());
      }
      ++processed;

      if (result.size() < PacketOverhead + CommandOverhead)
      {
        log::error(logcat, "short plaintext command packet from {}", m_RemoteAddr);
        continue;
      }

      log::debug(
          logcat, "Command {} from {}", static_cast<int>(result[PacketOverhead + 1]), m_RemoteAddr);
      switch (result[PacketOverhead + 1])
      {
        case Command::eXMIT:
          HandleXMIT(result, pre_verified, now);
          m_LastRX = now;
          m_ConsecutiveTXTimeouts = 0;
          break;
        case Command::eDATA:
          HandleDATA(result, now);
          m_LastRX = now;
          m_ConsecutiveTXTimeouts = 0;
          break;
        case Command::eACKS:
          HandleACKS(result, now);
          m_LastRX = now;
          m_ConsecutiveTXTimeouts = 0;
          break;
        case Command::ePING:
          HandlePING(result);
          m_LastRX = now;
          m_ConsecutiveTXTimeouts = 0;
          break;
        case Command::eNACK:
          HandleNACK(result, now);
          m_LastRX = now;
          m_ConsecutiveTXTimeouts = 0;
          break;
        case Command::eCLOS:
          m_LastRX = now;
          m_ConsecutiveTXTimeouts = 0;
          return HandleCLOS(result);
        case Command::eMACK:
          HandleMACK(result);
          m_LastRX = now;
          m_ConsecutiveTXTimeouts = 0;
          break;
        default:
          log::error(
              logcat,
              "invalid command {} from {}",
              static_cast<int>(result[PacketOverhead + 1]),
              m_RemoteAddr);
      }
    }
    if (m_State != State::Closed)
    {
      if (not m_SendMACKs.empty())
      {
        QueueMACKs();
      }
      FlushCryptoQueues();
      if (not m_VerifiedDeliverBatch.empty())
      {
        auto toDeliver = std::exchange(m_VerifiedDeliverBatch, {});
        auto* link = m_Parent;
        auto* router = link->Router();
        auto& targetActor =
            (router and router->logicActor().running()) ? router->logicActor() : linkActor;
        targetActor.dispatch(
            [self = shared_from_this(), link, batch = std::move(toDeliver)]() mutable {
              return link->Events().HandleLinkMessages(self, std::move(batch));
            });
      }
      if (not m_PlaintextInOrder.empty() or not m_PlaintextQueue.empty()
          or not m_PlaintextRecv.empty())
      {
        m_PlaintextEmpty.clear(std::memory_order_release);
        m_Parent->WakeupPlaintext(weak_from_this());
      }
    }
    return runtime::make_ready_task();
  }

  void
  Session::HandleMACK(const Packet_t& data)
  {
    auto keepalive = weak_from_this().lock();
    if (data.size() < (3 + PacketOverhead))
    {
      log::error(logcat, "impossibly short mack from {}", m_RemoteAddr);
      return;
    }
    byte_t numAcks = data[CommandOverhead + PacketOverhead];
    if (data.size() < 1 + CommandOverhead + PacketOverhead + (numAcks * sizeof(uint64_t)))
    {
      log::error(logcat, "short mack from {}", m_RemoteAddr);
      return;
    }
    log::trace(logcat, "got {} mack from {}", static_cast<int>(numAcks), m_RemoteAddr);
    std::vector<OutboundMessage> completed;
    const auto* ptr = data.data() + CommandOverhead + PacketOverhead + 1;
    while (numAcks > 0)
    {
      auto acked = llarp::load_big_to_host<uint64_t>(ptr);
      log::trace(logcat, "mack containing txid={} from {}", acked, m_RemoteAddr);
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
        log::trace(logcat, "ignored mack for txid={} from {}", acked, m_RemoteAddr);
      }
      ptr += sizeof(uint64_t);
      numAcks--;
    }
    if (not completed.empty())
      UpdateTXBacklog(true);
    for (auto& msg : completed)
    {
      msg.Completed();
    }
  }

  void
  Session::HandleNACK(const Packet_t& data, llarp_time_t now)
  {
    if (data.size() < (CommandOverhead + sizeof(uint64_t) + PacketOverhead))
    {
      log::error(logcat, "short nack from {}", m_RemoteAddr);
      return;
    }
    auto txid = llarp::load_big_to_host<uint64_t>(data.data() + CommandOverhead + PacketOverhead);
    log::trace(logcat, "got nack on {} from {}", txid, m_RemoteAddr);
    auto itr = m_TXMsgs.find(txid);
    if (itr != m_TXMsgs.end() && itr->second.ShouldRespondToNACK(now))
    {
      itr->second.m_LastNACK = now;
      std::vector<ILinkSession::Packet_t> pkts;
      pkts.emplace_back(itr->second.XMIT());
      if (itr->second.size() > FragmentSize)
        itr->second.FlushUnAckedInto(pkts, now);
      else
        itr->second.m_LastFlush = now;
      const bool hadPkts = not pkts.empty();
      const bool highPriority = (itr->second.m_ResendPriority > 0);
      if (highPriority)
      {
        for (auto& pkt : pkts)
          QueueEncryptPacket(std::move(pkt), true);
      }
      else
      {
        QueueEncryptBulkMessage(std::move(pkts));
      }
      if (hadPkts)
        m_Stats.totalRetransmitsTX.fetch_add(1, std::memory_order_relaxed);
    }
  }

  void
  Session::HandleXMIT(const Packet_t& data, bool pre_verified, llarp_time_t now)
  {
    static constexpr size_t XMITOverhead =
        (CommandOverhead + PacketOverhead + sizeof(uint16_t) + sizeof(uint64_t) + SHORTHASHSIZE);
    if (data.size() < XMITOverhead)
    {
      log::error(logcat, "short XMIT from {}", m_RemoteAddr);
      return;
    }
    const auto* pos = data.data() + CommandOverhead + PacketOverhead;
    auto sz = llarp::load_big_to_host<uint16_t>(pos);
    pos += sizeof(sz);
    auto rxid = llarp::load_big_to_host<uint64_t>(pos);
    pos += sizeof(rxid);
    const auto* p2 = pos + SHORTHASHSIZE;
    assert(p2 == data.data() + XMITOverhead);
    if (sz == 0 || sz > MAX_LINK_MSG_SIZE)
    {
      log::warning(logcat, "dropping XMIT with invalid size {} from {}", sz, m_RemoteAddr);
      return;
    }
    if (logcat->should_log(log::Level::lvl_trace))
      log::trace(
          logcat, "rxid={} sz={} h={} from {}", rxid, sz, llarp::to_hex(pos, p2), m_RemoteAddr);
    // check for replay
    if (m_ReplayFilter.Contains(rxid))
    {
      m_SendMACKs.emplace(rxid);
      log::trace(logcat, "duplicate rxid={} from {}", rxid, m_RemoteAddr);
      return;
    }
    {
      auto itr = m_RXMsgs.find(rxid);
      if (itr == m_RXMsgs.end())
      {
        if (m_RXMsgs.size() >= MaxSendQueueSize)
        {
          m_Stats.totalDroppedRX.fetch_add(1, std::memory_order_relaxed);
          log::warning(logcat, "dropping XMIT rxid={} from {}: RX queue full", rxid, m_RemoteAddr);
          return;
        }
        if (pre_verified and sz <= FragmentSize and (data.size() - XMITOverhead) == sz)
        {
          log::debug(logcat, "got pre-verified message {} from {}", rxid, m_RemoteAddr);
          if (m_ReplayFilter.Insert(rxid))
          {
            m_VerifiedDeliverBatch.emplace_back(
                data.data() + XMITOverhead, data.data() + XMITOverhead + sz);
            m_SendMACKs.emplace(rxid);
          }
          return;
        }
        ShortHash h{};
        std::ranges::copy(std::span{pos, h.size()}, h.begin());
        itr = m_RXMsgs.emplace(rxid, InboundMessage{rxid, sz, std::move(h), now}).first;

        sz = std::min(sz, uint16_t{FragmentSize});
        if ((data.size() - XMITOverhead) == sz)
        {
          const std::span<const byte_t> buf(data.data() + (data.size() - sz), sz);
          itr->second.HandleData(0, buf, now);
          maybe_queue_verify(itr);
        }
      }
      else
        log::trace(logcat, "got duplicate xmit on {} from {}", rxid, m_RemoteAddr);
    }
  }

  void
  Session::HandleDATA(const Packet_t& data, llarp_time_t now)
  {
    if (data.size() < (CommandOverhead + sizeof(uint16_t) + sizeof(uint64_t) + PacketOverhead))
    {
      log::error(logcat, "short DATA from {} {}", m_RemoteAddr, data.size());
      return;
    }
    auto sz = llarp::load_big_to_host<uint16_t>(data.data() + CommandOverhead + PacketOverhead);
    auto rxid = llarp::load_big_to_host<uint64_t>(
        data.data() + CommandOverhead + sizeof(uint16_t) + PacketOverhead);
    auto itr = m_RXMsgs.find(rxid);
    if (itr == m_RXMsgs.end())
    {
      if (not m_ReplayFilter.Contains(rxid))
      {
        log::trace(logcat, "no rxid={} for {}", rxid, m_RemoteAddr);
        auto nack = CreatePacket(Command::eNACK, 8);
        llarp::write_host_as_big(rxid, nack.data() + PacketOverhead + CommandOverhead);
        QueueEncryptPacket(std::move(nack), true);
      }
      else
      {
        log::trace(logcat, "replay hit for rxid={} for {}", rxid, m_RemoteAddr);
        m_SendMACKs.emplace(rxid);
      }
      return;
    }

    {
      const std::span<const byte_t> buf(
          data.data() + PacketOverhead + 12, data.size() - (PacketOverhead + 12));
      itr->second.HandleData(sz, buf, now);
      if (not itr->second.IsCompleted() and itr->second.ShouldSendGapACK(now))
      {
        QueueEncryptPacket(itr->second.MakeACKS(now), true);
      }
    }
    maybe_queue_verify(itr);
  }

  void
  Session::HandleACKS(const Packet_t& data, llarp_time_t now)
  {
    auto keepalive = weak_from_this().lock();
    if (data.size() < (11 + PacketOverhead))
    {
      log::error(logcat, "short ACKS from {}", m_RemoteAddr);
      return;
    }
    auto txid = llarp::load_big_to_host<uint64_t>(data.data() + 2 + PacketOverhead);
    auto itr = m_TXMsgs.find(txid);
    if (itr == m_TXMsgs.end())
    {
      log::trace(logcat, "no txid={} for {}", txid, m_RemoteAddr);
      return;
    }
    const bool first_ack = not itr->second.m_ReceivedACK;
    itr->second.Ack(data[10 + PacketOverhead]);

    if (itr->second.IsTransmitted())
    {
      log::debug(logcat, "sent message {} to {}", itr->first, m_RemoteAddr);
      m_Stats.totalAckedTX++;
      if (not IsZero(itr->second.m_Digest) && m_Stats.totalInFlightTX > 0)
        m_Stats.totalInFlightTX--;
      m_ToHash.erase(itr->first);
      auto msg = std::move(itr->second);
      m_TXMsgs.erase(itr);
      UpdateTXBacklog(true);
      msg.Completed();
    }
    else if (not IsZero(itr->second.m_Digest) && (first_ack || itr->second.ShouldFlush(now)))
    {
      std::optional<size_t> max_frag_idx;
      if (first_ack && not itr->second.ShouldFlush(now))
      {
        size_t highest = 0;
        for (size_t bit = 0; bit < itr->second.m_Acks.size(); ++bit)
        {
          if (itr->second.m_Acks.test(bit))
            highest = bit;
        }
        max_frag_idx = highest;
      }
      std::vector<ILinkSession::Packet_t> pkts;
      itr->second.FlushUnAckedInto(pkts, now, true, max_frag_idx);
      if (not pkts.empty())
      {
        m_Stats.totalRetransmitsTX.fetch_add(1, std::memory_order_relaxed);
        const bool highPriority = (itr->second.m_ResendPriority > 0);
        if (highPriority)
        {
          for (auto& pkt : pkts)
            QueueEncryptPacket(std::move(pkt), true);
        }
        else
        {
          QueueEncryptBulkMessage(std::move(pkts));
        }
      }
    }
  }

  runtime::Task<void>
  Session::HandleCLOS(const Packet_t&)
  {
    log::info(logcat, "remote closed by {}", m_RemoteAddr);
    co_await Close();
  }

  void
  Session::HandlePING(const Packet_t&)
  {}

  runtime::Task<bool>
  Session::SendKeepAlive()
  {
    if (m_State == State::Ready)
    {
      co_await EncryptAndSend(CreatePacket(Command::ePING, 0));
      co_return true;
    }
    co_return false;
  }

  bool
  Session::IsEstablished() const
  {
    return m_State == State::Ready || m_State == State::LinkIntro;
  }

  bool
  Session::IsReady() const
  {
    return m_State == State::Ready;
  }

  runtime::Task<bool>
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
            if (not co_await HandleGotIntro(std::move(data)))
              co_return false;
          }
          else
          {
            log::debug(logcat, "bad intro from {}", m_RemoteAddr);
            co_return false;
          }
        }
        break;
      case State::Introduction:
        if (m_Inbound)
        {
          // we are replying to an intro ack
          if (not HandleCreateSessionRequest(std::move(data)))
            co_return false;
        }
        else
        {
          // we got an intro ack
          // send a session request
          if (not co_await HandleGotIntroAck(std::move(data)))
            co_return false;
        }
        break;
      case State::LinkIntro:
      default:
        HandleSessionData(std::move(data));
        break;
    }
    co_return true;
  }

  std::string_view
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
      const auto msgid = itr->first;
      log::debug(logcat, "message {} is completed", msgid);
      if (itr->second.Verify())
      {
        log::debug(logcat, "got verified message {} from {}", msgid, m_RemoteAddr);
        if (m_ReplayFilter.Insert(msgid))
        {
          m_VerifiedDeliverBatch.emplace_back(std::move(itr->second.m_Data));
          m_SendMACKs.emplace(msgid);
        }
      }
      else
      {
        log::warning(logcat, "hash mismatch for message {} from {}", msgid, m_RemoteAddr);
      }
      m_RXMsgs.erase(itr);
    }
    else
      log::debug(logcat, "message {} is not completed", itr->first);
  }
}  // namespace llarp::iwp
