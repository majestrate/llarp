#include <llarp/util/alloc.h>
#include <llarp/path/path.hpp>

#include <llarp/dht/context.hpp>
#include <llarp/exit/context.hpp>
#include <llarp/exit/exit_messages.hpp>
#include <llarp/link/i_link_manager.hpp>
#include <llarp/messages/discard.hpp>
#include <llarp/messages/relay_commit.hpp>
#include <llarp/messages/relay_status.hpp>
#include <llarp/net/ip_packet.hpp>
#include <llarp/serialize.hpp>
#include <llarp/path/path_context.hpp>
#include <llarp/path/transit_hop.hpp>
#include <llarp/router/abstractrouter.hpp>
#include <llarp/routing/path_latency_message.hpp>
#include <llarp/routing/path_transfer_message.hpp>
#include <llarp/routing/handler.hpp>
#include <llarp/util/buffer.hpp>
#include <llarp/util/fair_queue.hpp>
#include <llarp/util/logging.hpp>
#include <llarp/util/mem.hpp>
#include <llarp/encoding/endian.hpp>
#include <sodium/crypto_shorthash_siphash24.h>
#include <sodium/utils.h>
#include <algorithm>
#include <array>
#include <cstring>

namespace llarp::path
{
  namespace
  {
    auto logcat = log::Cat("path");
    constexpr llarp_time_t UpstreamDropWarnInterval = 5s;

    /// Keyed SipHash-2-4-128 of `nonce` using the hop's `pathKey` and `pathID`.
    std::pair<uint64_t, uint64_t>
    HashTransitNonce(
        const SharedSecret& pathKey, const PathID_t& pathID, const TunnelNonce& nonce) noexcept
    {
      static_assert(SHAREDKEYSIZE == 2 * crypto_shorthash_siphashx24_KEYBYTES);
      static_assert(crypto_shorthash_siphashx24_BYTES == 2 * sizeof(uint64_t));

      constexpr size_t HalfKey = crypto_shorthash_siphashx24_KEYBYTES;
      std::array<unsigned char, TUNNONCESIZE + HalfKey + PathID_t::SIZE> msg{};
      std::memcpy(msg.data(), nonce.data(), TUNNONCESIZE);
      std::memcpy(msg.data() + TUNNONCESIZE, pathKey.data() + HalfKey, HalfKey);
      std::memcpy(msg.data() + TUNNONCESIZE + HalfKey, pathID.data(), PathID_t::SIZE);

      std::array<unsigned char, crypto_shorthash_siphashx24_BYTES> out{};
      crypto_shorthash_siphashx24(out.data(), msg.data(), msg.size(), pathKey.data());
      llarp::Zero(std::span<byte_t>{msg.data() + TUNNONCESIZE, HalfKey});

      uint64_t h1 = 0;
      uint64_t h2 = 0;
      std::memcpy(&h1, out.data(), sizeof(h1));
      std::memcpy(&h2, out.data() + sizeof(h1), sizeof(h2));
      return {h1, h2};
    }
  }  // namespace
  std::string
  TransitHopInfo::ToString() const
  {
    return fmt::format(
        "[TransitHopInfo tx={} rx={} upstream={} downstream={}]",
        PathID_t{txID},
        PathID_t{rxID},
        RouterID{upstream},
        RouterID{downstream});
  }

  runtime::Task<bool>
  TransitHop::HandleHiddenServiceFrame(const service::ProtocolFrame& /*frame*/)
  {
    /// TODO: implement me
    log::warning(logcat, "Got hidden service data on transit hop");
    return runtime::make_ready_task(false);
  }

  runtime::Actor&
  TransitHop::owningActor() const noexcept
  {
    return m_Actor;
  }

  PathID_t
  TransitHop::RXID() const
  {
    return info.rxID;
  }

  bool
  TransitHop::operator<(const TransitHop& other) const
  {
    return info < other.info;
  }

  bool
  TransitHop::IsEndpoint(const RouterID& us) const
  {
    return info.upstream == us;
  }

  llarp_time_t
  TransitHop::LastRemoteActivityAt() const
  {
    return m_LastActivity;
  }

  bool
  TransitHop::ExpiresSoon(llarp_time_t now, llarp_time_t dlt) const
  {
    return now >= ExpireTime() - dlt;
  }

  TransitHop::TransitHop(runtime::Actor& actor) : IHopHandler{}, m_Actor{actor}
  {}

  bool
  TransitHop::Expired(llarp_time_t now) const
  {
    return destroy || (now >= ExpireTime());
  }

  llarp_time_t
  TransitHop::ExpireTime() const
  {
    return started + lifetime;
  }

  runtime::Task<bool>
  TransitHop::HandleLRSM(uint64_t status, std::array<EncryptedFrame, 8>& frames, AbstractRouter* r)
  {
    auto msg = std::make_shared<LR_StatusMessage>(frames);
    msg->status = status;
    msg->pathid = info.rxID;

    // TODO: add to IHopHandler some notion of "path status"

    const uint64_t ourStatus = LR_StatusRecord::SUCCESS;

    msg->AddFrame(pathKey, ourStatus);
    co_await LR_StatusMessage::QueueSendMessage(
        r, info.downstream, std::move(msg), shared_from_this());
    co_return true;
  }

  TransitHopInfo::TransitHopInfo(const RouterID& down, const LR_CommitRecord& record)
      : txID(record.txid), rxID(record.rxid), upstream(record.nextHop), downstream(down)
  {}

  uint64_t
  TransitHop::RelayMessageVersion() const noexcept
  {
    return m_RelayVersion.load(std::memory_order_relaxed);
  }

  runtime::Task<bool>
  TransitHop::SendRoutingMessage(const routing::IMessage& msg, AbstractRouter* r)
  {
    return SendRoutingMessageWithFlags(msg, r, 0);
  }

  runtime::Task<bool>
  TransitHop::SendRoutingMessageWithFlags(
      const routing::IMessage& msg, AbstractRouter* r, byte_t tunnel_flags)
  {
    if (!IsEndpoint(r->PublicKey()))
      return runtime::make_ready_task(false);

    std::array<byte_t, MAX_LINK_MSG_SIZE - 128> tmp{};
    auto buf_storage = std::span<byte_t>(tmp);
    auto buf = buf_storage;
    try
    {
      serialize::Encode(buf, msg);
    }
    catch (const std::exception&)
    {
      log::error(logcat, "failed to encode routing message");
      return runtime::make_ready_task(false);
    }
    TunnelNonce N;
    Randomize(N);
    const uint64_t relay_ver = RelayMessageVersion();
    if (IsTunnelECNVersion(relay_ver))
      SetTunnelNonceFlags(N, tunnel_flags);
    buf = llarp::span_consumed(buf_storage, buf);
    // pad to nearest MESSAGE_PAD_SIZE bytes
    auto dlt = buf.size() % pad_size;
    if (dlt)
    {
      dlt = pad_size - dlt;
      if (buf.size() + dlt > buf_storage.size())
        return runtime::make_ready_task(false);
      CryptoManager::instance()->randbytes(buf_storage.data() + buf.size(), dlt);
      buf = buf_storage.first(buf.size() + dlt);
    }
    std::vector<byte_t> payload(buf.begin(), buf.end());
    return HandleDownstream(std::move(payload), N, r, relay_ver);
  }

  void
  TransitWorker::RunDownstream(size_t shard_idx)
  {
    util::SetThreadName("llarp-down");
    auto& queue = *m_DownstreamShards[shard_idx];
    auto process = [this](auto& item, llarp_time_t now) -> bool {
      auto& ev = item.second;
      auto transit_hop_ptr = item.first.lock();
      if (not transit_hop_ptr)
        return false;
      const auto replay_nonce = ReplayFilterNonce(ev.nonce, ev.version);
      const auto [h1, h2] =
          HashTransitNonce(transit_hop_ptr->pathKey, transit_hop_ptr->info.rxID, replay_nonce);
      if (not transit_hop_ptr->m_DownstreamReplayFilter)
      {
        transit_hop_ptr->m_DownstreamReplayFilter.emplace(
            TransitHop::ReplayRotateInterval,
            TransitHop::ReplayFilterWords,
            TransitHop::ReplayFilterHashes,
            TransitHop::ReplayFilterMaxItems);
      }
      if (not transit_hop_ptr->m_DownstreamReplayFilter->Insert(h1, h2, now))
      {
        log::debug(logcat, "dropping replayed downstream packet on {}", transit_hop_ptr->info);
        return false;
      }
      RelayDownstreamMessage msg{};
      msg.version = ev.version;
      msg.pathid = PathID_t{transit_hop_ptr->info.rxID};
      msg.Y = XorTunnelNonce(ev.nonce, transit_hop_ptr->nonceXOR, ev.version);
      if (ev.wire.valid)
      {
        const std::span<byte_t> x_buf(
            ev.payload.data() + ev.wire.payload_offset, ev.wire.payload_size);
        CryptoManager::instance()->xchacha20(x_buf, transit_hop_ptr->pathKey, ev.nonce);
        std::memcpy(ev.payload.data() + ev.wire.path_offset, msg.pathid.data(), msg.pathid.size());
        std::memcpy(ev.payload.data() + ev.wire.nonce_offset, msg.Y.data(), msg.Y.size());
        msg.encoded = std::move(ev.payload);
        msg.encoded_flags_offset = IsTunnelECNVersion(ev.version)
            ? static_cast<uint32_t>(ev.wire.nonce_offset + TUNNEL_NONCE_FLAGS_INDEX)
            : 0;
        msg.encoded_payload_size = ev.wire.payload_size;
      }
      else
      {
        const std::span<byte_t> buf(ev.payload);
        CryptoManager::instance()->xchacha20(buf, transit_hop_ptr->pathKey, ev.nonce);
        msg.X = std::move(ev.payload);
      }
      return m_DownstreamGather.tryPushBack(std::make_pair(std::move(item.first), std::move(msg)))
          == thread::QueueReturn::Success;
    };

    while (auto maybe = queue.popFrontOrDisabled())
    {
      const auto now = time_now_ms();
      bool pushed = process(*maybe, now);
      size_t count = 1;
      while (count < 64)
      {
        auto next = queue.tryPopFront();
        if (not next)
          break;
        pushed = process(*next, now) or pushed;
        ++count;
      }
      if (pushed)
        TriggerGather();
    }
  }

  void
  TransitWorker::RunUpstream(size_t shard_idx)
  {
    util::SetThreadName("llarp-up");
    auto& queue = *m_UpstreamShards[shard_idx];
    auto process = [this](auto& item, llarp_time_t now) -> bool {
      auto transit_hop_ptr = item.first.lock();
      if (not transit_hop_ptr)
        return false;
      auto& ev = item.second;
      const auto replay_nonce = ReplayFilterNonce(ev.nonce, ev.version);
      const auto [h1, h2] =
          HashTransitNonce(transit_hop_ptr->pathKey, transit_hop_ptr->info.txID, replay_nonce);
      if (not transit_hop_ptr->m_UpstreamReplayFilter)
      {
        transit_hop_ptr->m_UpstreamReplayFilter.emplace(
            TransitHop::ReplayRotateInterval,
            TransitHop::ReplayFilterWords,
            TransitHop::ReplayFilterHashes,
            TransitHop::ReplayFilterMaxItems);
      }
      if (not transit_hop_ptr->m_UpstreamReplayFilter->Insert(h1, h2, now))
      {
        log::debug(logcat, "dropping replayed upstream packet on {}", transit_hop_ptr->info);
        return false;
      }
      RelayUpstreamMessage msg{};
      msg.version = ev.version;
      msg.pathid = PathID_t{transit_hop_ptr->info.txID};
      msg.Y = XorTunnelNonce(ev.nonce, TunnelNonce{transit_hop_ptr->nonceXOR}, ev.version);
      if (ev.wire.valid)
      {
        const std::span<byte_t> x_buf(
            ev.payload.data() + ev.wire.payload_offset, ev.wire.payload_size);
        CryptoManager::instance()->xchacha20(x_buf, transit_hop_ptr->pathKey, ev.nonce);
        std::memcpy(ev.payload.data() + ev.wire.path_offset, msg.pathid.data(), msg.pathid.size());
        std::memcpy(ev.payload.data() + ev.wire.nonce_offset, msg.Y.data(), msg.Y.size());
        msg.encoded = std::move(ev.payload);
        msg.encoded_flags_offset = IsTunnelECNVersion(ev.version)
            ? static_cast<uint32_t>(ev.wire.nonce_offset + TUNNEL_NONCE_FLAGS_INDEX)
            : 0;
        msg.encoded_payload_size = ev.wire.payload_size;
      }
      else
      {
        const std::span<byte_t> buf(ev.payload);
        CryptoManager::instance()->xchacha20(buf, transit_hop_ptr->pathKey, ev.nonce);
        msg.X = std::move(ev.payload);
      }
      return m_UpstreamGather.tryPushBack(std::make_pair(std::move(item.first), std::move(msg)))
          == thread::QueueReturn::Success;
    };

    while (auto maybe = queue.popFrontOrDisabled())
    {
      const auto now = time_now_ms();
      bool pushed = process(*maybe, now);
      size_t count = 1;
      while (count < 64)
      {
        auto next = queue.tryPopFront();
        if (not next)
          break;
        pushed = process(*next, now) or pushed;
        ++count;
      }
      if (pushed)
        TriggerGather();
    }
  }

  runtime::Task<void>
  TransitWorker::Gather()
  {
    static constexpr size_t MaxBatchQuantum = 4;
    auto* r = m_PathContext.Router();

    std::unordered_map<TransitHop_ptr, std::vector<RelayUpstreamMessage>> upstream;
    while (auto maybe = m_UpstreamGather.tryPopFront())
    {
      if (auto transit_hop = maybe->first.lock())
      {
        upstream[transit_hop].emplace_back(std::move(maybe->second));
      }
    }

    if (upstream.size() == 1)
    {
      auto& [ptr, msgs] = *upstream.begin();
      if (r and ptr->IsEndpoint(r->PublicKey()))
      {
        auto& hopActor = ptr->owningActor();
        hopActor.dispatch([p = ptr, batch = std::move(msgs), r]() mutable {
          p->EnqueueUpstreamChunk(std::move(batch), r);
        });
      }
      else
        co_await ptr->HandleAllUpstream(std::move(msgs), r);
    }
    else if (upstream.size() > 1)
    {
      struct UpBucket
      {
        PathID_t key{};
        TransitHop_ptr hop;
        std::vector<RelayUpstreamMessage> msgs;
        size_t idx{0};
      };
      std::vector<UpBucket> buckets;
      buckets.reserve(upstream.size());
      for (auto& [ptr, msgs] : upstream)
      {
        buckets.push_back(UpBucket{.key = ptr->RXID(), .hop = ptr, .msgs = std::move(msgs)});
      }
      std::vector<std::pair<TransitHop_ptr, std::vector<RelayUpstreamMessage>>> slices;
      util::DrainRoundRobinBuckets(
          buckets,
          m_UpstreamCursor,
          [](const UpBucket& a, const UpBucket& b) { return a.key < b.key; },
          [&](UpBucket& b) {
            if (b.idx >= b.msgs.size())
              return false;
            const size_t end = std::min(b.msgs.size(), b.idx + MaxBatchQuantum);
            std::vector<RelayUpstreamMessage> chunk;
            chunk.reserve(end - b.idx);
            for (; b.idx < end; ++b.idx)
              chunk.emplace_back(std::move(b.msgs[b.idx]));
            slices.emplace_back(b.hop, std::move(chunk));
            return b.idx < b.msgs.size();
          });
      for (auto& [ptr, chunk] : slices)
      {
        if (r and ptr->IsEndpoint(r->PublicKey()))
        {
          auto& hopActor = ptr->owningActor();
          hopActor.dispatch([p = ptr, batch = std::move(chunk), r]() mutable {
            p->EnqueueUpstreamChunk(std::move(batch), r);
          });
        }
        else
          co_await ptr->HandleAllUpstream(std::move(chunk), r);
      }
    }

    std::unordered_map<TransitHop_ptr, std::vector<RelayDownstreamMessage>> downstream;
    while (auto maybe = m_DownstreamGather.tryPopFront())
    {
      if (auto transit_hop = maybe->first.lock())
      {
        downstream[transit_hop].emplace_back(std::move(maybe->second));
      }
    }

    if (downstream.size() == 1)
    {
      auto& [ptr, msgs] = *downstream.begin();
      co_await ptr->HandleAllDownstream(std::move(msgs), r);
    }
    else if (downstream.size() > 1)
    {
      struct DownBucket
      {
        PathID_t key{};
        TransitHop_ptr hop;
        std::vector<RelayDownstreamMessage> msgs;
        size_t idx{0};
      };
      std::vector<DownBucket> buckets;
      buckets.reserve(downstream.size());
      for (auto& [ptr, msgs] : downstream)
      {
        buckets.push_back(DownBucket{.key = ptr->RXID(), .hop = ptr, .msgs = std::move(msgs)});
      }
      std::vector<std::pair<TransitHop_ptr, std::vector<RelayDownstreamMessage>>> slices;
      util::DrainRoundRobinBuckets(
          buckets,
          m_DownstreamCursor,
          [](const DownBucket& a, const DownBucket& b) { return a.key < b.key; },
          [&](DownBucket& b) {
            if (b.idx >= b.msgs.size())
              return false;
            const size_t end = std::min(b.msgs.size(), b.idx + MaxBatchQuantum);
            std::vector<RelayDownstreamMessage> chunk;
            chunk.reserve(end - b.idx);
            for (; b.idx < end; ++b.idx)
              chunk.emplace_back(std::move(b.msgs[b.idx]));
            slices.emplace_back(b.hop, std::move(chunk));
            return b.idx < b.msgs.size();
          });
      for (auto& [ptr, chunk] : slices)
        co_await ptr->HandleAllDownstream(std::move(chunk), r);
    }
  }

  // handle data in upstream direction
  runtime::Task<bool>
  TransitHop::HandleUpstream(
      std::vector<byte_t> X, TunnelNonce Y, AbstractRouter* r, uint64_t version)
  {
    TrafficEvent_t pkt{.payload = std::move(X), .nonce = Y, .version = version};
    r->transitWorker().SubmitUpstream(weak_from_this(), std::move(pkt));
    return runtime::make_ready_task(true);
  }

  // handle data in downstream direction
  runtime::Task<bool>
  TransitHop::HandleDownstream(
      std::vector<byte_t> X, TunnelNonce Y, AbstractRouter* r, uint64_t version)
  {
    TrafficEvent_t pkt{.payload = std::move(X), .nonce = Y, .version = version};
    r->transitWorker().SubmitDownstream(weak_from_this(), std::move(pkt));
    return runtime::make_ready_task(true);
  }

  void
  TransitWorker::SubmitDownstream(std::weak_ptr<TransitHop> hop, IHopHandler::TrafficEvent_t ev)
  {
    m_DownstreamInFlight.fetch_add(1, std::memory_order_seq_cst);
    const size_t num_shards = m_NumDownstreamShards.load(std::memory_order_seq_cst);
    if (num_shards != 0)
    {
      if (auto locked = hop.lock())
      {
        size_t shard = locked->m_DownstreamShard.load(std::memory_order_relaxed);
        if (shard == TransitHop::UnassignedShard)
        {
          static std::atomic<size_t> nextDownstreamShard{0};
          const size_t picked = nextDownstreamShard.fetch_add(1, std::memory_order_relaxed);
          size_t expected = TransitHop::UnassignedShard;
          if (locked->m_DownstreamShard.compare_exchange_strong(
                  expected, picked, std::memory_order_relaxed))
            shard = picked;
          else
            shard = expected;
        }
        auto& queue = *m_DownstreamShards[shard % num_shards];
        queue.tryPushBack(std::make_pair(std::move(hop), std::move(ev)));
      }
    }
    m_DownstreamInFlight.fetch_sub(1, std::memory_order_release);
  }

  void
  TransitWorker::SubmitUpstream(std::weak_ptr<TransitHop> hop, IHopHandler::TrafficEvent_t ev)
  {
    m_UpstreamInFlight.fetch_add(1, std::memory_order_seq_cst);
    const size_t num_shards = m_NumUpstreamShards.load(std::memory_order_seq_cst);
    if (num_shards != 0)
    {
      if (auto locked = hop.lock())
      {
        size_t shard = locked->m_UpstreamShard.load(std::memory_order_relaxed);
        if (shard == TransitHop::UnassignedShard)
        {
          static std::atomic<size_t> nextUpstreamShard{0};
          const size_t picked = nextUpstreamShard.fetch_add(1, std::memory_order_relaxed);
          size_t expected = TransitHop::UnassignedShard;
          if (locked->m_UpstreamShard.compare_exchange_strong(
                  expected, picked, std::memory_order_relaxed))
            shard = picked;
          else
            shard = expected;
        }
        auto& queue = *m_UpstreamShards[shard % num_shards];
        queue.tryPushBack(std::make_pair(std::move(hop), std::move(ev)));
      }
    }
    m_UpstreamInFlight.fetch_sub(1, std::memory_order_release);
  }

  void
  TransitWorker::Start(size_t upstream_threads, size_t downstream_threads)
  {
    if (m_NumUpstreamShards.load(std::memory_order_acquire) != 0
        or m_NumDownstreamShards.load(std::memory_order_acquire) != 0)
      return;
    if (upstream_threads == 0)
      upstream_threads = 1;
    if (downstream_threads == 0)
      downstream_threads = 1;

    m_UpstreamShards.reserve(upstream_threads);
    for (size_t i = 0; i < upstream_threads; ++i)
      m_UpstreamShards.emplace_back(std::make_unique<SubmitQueue_t>(queue_length));

    m_DownstreamShards.reserve(downstream_threads);
    for (size_t i = 0; i < downstream_threads; ++i)
      m_DownstreamShards.emplace_back(std::make_unique<SubmitQueue_t>(queue_length));

    m_NumUpstreamShards.store(m_UpstreamShards.size(), std::memory_order_release);
    m_NumDownstreamShards.store(m_DownstreamShards.size(), std::memory_order_release);

    m_Threads.reserve(upstream_threads + downstream_threads);
    for (size_t i = 0; i < upstream_threads; ++i)
      m_Threads.emplace_back([self = this, i]() { self->RunUpstream(i); });
    for (size_t i = 0; i < downstream_threads; ++i)
      m_Threads.emplace_back([self = this, i]() { self->RunDownstream(i); });
  }

  TransitWorker::TransitWorker(PathContext& ctx, runtime::Actor& actor)
      : m_UpstreamGather{queue_length}
      , m_DownstreamGather{queue_length}
      , m_PathContext{ctx}
      , m_Actor{actor}
  {}

  void
  TransitWorker::TriggerGather()
  {
    if (not m_GatherScheduled.exchange(true, std::memory_order_seq_cst))
    {
      const bool need_defer = m_Actor.on_actor();
      m_Actor.dispatch([this, need_defer] { return GatherLoop(need_defer); });
    }
  }

  runtime::Task<void>
  TransitWorker::GatherLoop(bool need_defer)
  {
    struct GatherGuard
    {
      std::atomic<bool>& flag;
      bool active{true};
      ~GatherGuard() noexcept
      {
        if (active)
          flag.store(false, std::memory_order_seq_cst);
      }
    } guard{.flag = m_GatherScheduled};

    if (need_defer and not co_await m_Actor.defer())
      co_return;
    while (true)
    {
      try
      {
        co_await Gather();
      }
      catch (const std::exception& e)
      {
        log::error(logcat, "transit gather loop failed: {}", e.what());
      }
      catch (...)
      {
        log::error(logcat, "transit gather loop failed with non-standard exception");
      }
      m_GatherScheduled.store(false, std::memory_order_seq_cst);
      guard.active = false;
      if (not m_Actor.running() or (m_UpstreamGather.empty() and m_DownstreamGather.empty()))
        co_return;
      if (m_GatherScheduled.exchange(true, std::memory_order_seq_cst))
        co_return;
      guard.active = true;
    }
  }

  TransitWorker::~TransitWorker()
  {
    m_NumUpstreamShards.store(0, std::memory_order_seq_cst);
    m_NumDownstreamShards.store(0, std::memory_order_seq_cst);
    while (m_UpstreamInFlight.load(std::memory_order_seq_cst) != 0
           or m_DownstreamInFlight.load(std::memory_order_seq_cst) != 0)
    {
      std::this_thread::yield();
    }
    for (auto& shard : m_UpstreamShards)
      shard->disable();
    for (auto& shard : m_DownstreamShards)
      shard->disable();
    for (auto& th : m_Threads)
      th.join();
  }

  void
  TransitHop::EnqueueUpstreamChunk(std::vector<RelayUpstreamMessage> msgs, AbstractRouter* r)
  {
    auto& actor = owningActor();
    if (msgs.empty() or not actor.running())
      return;
    if (m_PendingUpstreamChunks.size() >= MaxPendingUpstreamChunks)
    {
      m_PendingUpstreamChunks.pop_front();
      ++m_DroppedUpstreamChunks;
      const auto now = r ? r->Now() : time_now_ms();
      if (m_LastUpstreamDropWarn == 0s or now >= m_LastUpstreamDropWarn + UpstreamDropWarnInterval)
      {
        log::warning(
            logcat,
            "{} pending upstream queue full ({}), dropped {} oldest chunk(s)",
            info,
            MaxPendingUpstreamChunks,
            m_DroppedUpstreamChunks);
        m_DroppedUpstreamChunks = 0;
        m_LastUpstreamDropWarn = now;
      }
    }
    m_PendingUpstreamChunks.emplace_back(std::move(msgs));
    if (m_DrainingUpstream)
      return;
    m_DrainingUpstream = true;
    actor.dispatch([self = shared_from_this(), r]() { return self->DrainUpstreamChunks(r); });
  }

  runtime::Task<void>
  TransitHop::DrainUpstreamChunks(AbstractRouter* r)
  {
    auto self = shared_from_this();
    struct DrainGuard
    {
      bool& flag;
      ~DrainGuard() noexcept
      {
        flag = false;
      }
    } guard{m_DrainingUpstream};

    auto& actor = owningActor();
    if (not actor.running())
      co_return;
    try
    {
      // Defer onto the back of owningActor()'s mailbox before handling the first chunk so
      // TransitWorker::Gather() finishes dispatching sibling hops without running endpoint work
      // inline.
      if (not co_await actor.defer())
        co_return;
    }
    catch (const std::exception&)
    {
      co_return;
    }

    while (not m_PendingUpstreamChunks.empty())
    {
      auto chunk = std::move(m_PendingUpstreamChunks.front());
      m_PendingUpstreamChunks.pop_front();
      try
      {
        co_await HandleAllUpstream(std::move(chunk), r);
      }
      catch (const std::exception& e)
      {
        log::error(logcat, "{} failed to handle upstream chunk: {}", info, e.what());
      }
      catch (...)
      {
        log::error(logcat, "{} failed to handle upstream chunk with non-standard exception", info);
      }
      if (not actor.running())
        break;
      try
      {
        if (not co_await actor.schedule())
          break;
      }
      catch (const std::exception&)
      {
        break;
      }
      if (not m_PendingUpstreamChunks.empty() and actor.running())
      {
        try
        {
          // Yield to the back of owningActor()'s mailbox between chunks so sibling hops sharing
          // the same actor get fair round-robin turns while preserving strict per-hop FIFO order.
          if (not co_await actor.defer())
            break;
        }
        catch (const std::exception&)
        {
          if (not actor.running())
            break;
        }
      }
    }
  }

  runtime::Task<void>
  TransitHop::HandleAllUpstream(std::vector<RelayUpstreamMessage> msgs, AbstractRouter* r)
  {
    auto self = shared_from_this();
    auto& actor = owningActor();
    if (not co_await actor.schedule())
      co_return;
    if (IsEndpoint(r->PublicKey()))
    {
      for (const auto& msg : msgs)
      {
        const byte_t inbound_flags = ExtractTunnelNonceFlags(msg.Y, msg.version);
        const std::span<const byte_t> buf{msg.X.data(), msg.X.size()};
        bool parsed = false;
        try
        {
          parsed = co_await r->ParseRoutingMessageBuffer(buf, this, info.rxID, inbound_flags);
        }
        catch (const std::exception& e)
        {
          log::error(logcat, "exception parsing upstream data on endpoint {}: {}", info, e.what());
        }
        catch (...)
        {
          log::error(logcat, "non-standard exception parsing upstream data on endpoint {}", info);
        }
        if (parsed)
        {
          if (IsTunnelECNVersion(msg.version)
              and m_RelayVersion.load(std::memory_order_relaxed) != RELAY_VERSION_ECN)
            m_RelayVersion.store(RELAY_VERSION_ECN, std::memory_order_relaxed);
        }
        else
        {
          log::warning(logcat, "invalid upstream data on endpoint {}", info);
        }
        if (not actor.running())
          co_return;
        if (not co_await actor.schedule())
          co_return;
        m_LastActivity = r->Now();
      }
      co_return;
    }
    std::vector<PreEncodedMessage> pre_encoded;
    std::vector<const ILinkMessage*> batch;
    for (auto& msg : msgs)
    {
      if (not msg.encoded.empty())
      {
        if (not batch.empty())
        {
          co_await r->QueueManyToOrQueue(info.upstream, batch);
          batch.clear();
        }
        log::debug(
            logcat,
            "relay {} bytes upstream from {} to {}",
            msg.encoded_payload_size,
            info.downstream,
            info.upstream);
        pre_encoded.emplace_back(
            PreEncodedMessage{
                .message = std::move(msg.encoded),
                .pathid = msg.pathid,
                .flowKey = msg.flow_key,
                .priority = msg.Priority(),
                .tunnelFlagsOffset = msg.encoded_flags_offset,
            });
      }
      else
      {
        if (not pre_encoded.empty())
        {
          co_await r->outboundMessageHandler().QueuePreEncodedMessagesNoWait(
              info.upstream, std::move(pre_encoded));
          pre_encoded.clear();
        }
        log::debug(
            logcat,
            "relay {} bytes upstream from {} to {}",
            msg.X.size(),
            info.downstream,
            info.upstream);
        batch.push_back(&msg);
      }
    }
    if (not pre_encoded.empty())
    {
      co_await r->outboundMessageHandler().QueuePreEncodedMessagesNoWait(
          info.upstream, std::move(pre_encoded));
    }
    if (not batch.empty())
      co_await r->QueueManyToOrQueue(info.upstream, batch);
  }

  runtime::Task<void>
  TransitHop::HandleAllDownstream(std::vector<RelayDownstreamMessage> msgs, AbstractRouter* r)
  {
    auto self = shared_from_this();
    auto& actor = owningActor();
    if (not actor.on_actor() and not co_await actor.schedule())
      co_return;
    std::vector<PreEncodedMessage> pre_encoded;
    std::vector<const ILinkMessage*> batch;
    for (auto& msg : msgs)
    {
      if (not msg.encoded.empty())
      {
        if (not batch.empty())
        {
          co_await r->QueueManyToOrQueue(info.downstream, batch);
          batch.clear();
        }
        log::debug(
            logcat,
            "relay {} bytes downstream from {} to {}",
            msg.encoded_payload_size,
            info.upstream,
            info.downstream);
        pre_encoded.emplace_back(
            PreEncodedMessage{
                .message = std::move(msg.encoded),
                .pathid = msg.pathid,
                .flowKey = msg.flow_key,
                .priority = msg.Priority(),
                .tunnelFlagsOffset = msg.encoded_flags_offset,
            });
      }
      else
      {
        if (not pre_encoded.empty())
        {
          co_await r->outboundMessageHandler().QueuePreEncodedMessagesNoWait(
              info.downstream, std::move(pre_encoded));
          pre_encoded.clear();
        }
        log::debug(
            logcat,
            "relay {} bytes downstream from {} to {}",
            msg.X.size(),
            info.upstream,
            info.downstream);
        batch.push_back(&msg);
      }
    }
    if (not pre_encoded.empty())
    {
      co_await r->outboundMessageHandler().QueuePreEncodedMessagesNoWait(
          info.downstream, std::move(pre_encoded));
    }
    if (not batch.empty())
      co_await r->QueueManyToOrQueue(info.downstream, batch);
  }

  /// this is where a DHT message is handled at the end of a path, that is,
  /// where a SNode receives a DHT message from a client along a path.
  runtime::Task<bool>
  TransitHop::HandleDHTMessage(const llarp::dht::IMessage& msg, AbstractRouter* r)
  {
    co_return co_await r->dht()->impl->RelayRequestForPath(info.rxID, msg);
  }

  runtime::Task<bool>
  TransitHop::HandlePathLatencyMessage(
      const llarp::routing::PathLatencyMessage& msg, AbstractRouter* r)
  {
    llarp::routing::PathLatencyMessage reply;
    reply.L = msg.T;
    reply.S = msg.S;
    co_return co_await SendRoutingMessage(reply, r);
  }

  runtime::Task<bool>
  TransitHop::HandlePathConfirmMessage(
      [[maybe_unused]] const llarp::routing::PathConfirmMessage& msg,
      [[maybe_unused]] AbstractRouter* r)
  {
    log::warning(logcat, "unwarranted path confirm message on {}", info);
    co_return false;
  }

  runtime::Task<bool>
  TransitHop::HandleDataDiscardMessage(
      [[maybe_unused]] const llarp::routing::DataDiscardMessage& msg,
      [[maybe_unused]] AbstractRouter* r)
  {
    log::warning(logcat, "unwarranted path data discard message on {}", info);
    co_return false;
  }

  runtime::Task<bool>
  TransitHop::HandleObtainExitMessage(
      const llarp::routing::ObtainExitMessage& msg, AbstractRouter* r)
  {
    if (msg.Verify() && r->exitContext().ObtainNewExit(msg.I, info.rxID, msg.E != 0))
    {
      llarp::routing::GrantExitMessage grant;
      grant.S = NextSeqNo();
      grant.T = msg.T;
      if (!grant.Sign(r->identity()))
      {
        log::error(logcat, "Failed to sign grant exit message");
        co_return false;
      }
      co_return co_await SendRoutingMessage(grant, r);
    }
    // TODO: exponential backoff
    // TODO: rejected policies
    llarp::routing::RejectExitMessage reject;
    reject.S = NextSeqNo();
    reject.T = msg.T;
    if (!reject.Sign(r->identity()))
    {
      log::error(logcat, "Failed to sign reject exit message");
      co_return false;
    }
    co_return co_await SendRoutingMessage(reject, r);
  }

  runtime::Task<bool>
  TransitHop::HandleCloseExitMessage(const llarp::routing::CloseExitMessage& msg, AbstractRouter* r)
  {
    const llarp::routing::DataDiscardMessage discard(info.rxID, msg.S);
    auto ep = r->exitContext().FindEndpointForPath(info.rxID);
    if (ep && msg.Verify(ep->PubKey()))
    {
      llarp::routing::CloseExitMessage reply;
      reply.Y = msg.Y;
      reply.S = NextSeqNo();
      if (reply.Sign(r->identity()))
      {
        if (co_await SendRoutingMessage(reply, r))
        {
          auto& logicActor = r->logicActor();
          if (not co_await logicActor.schedule())
            co_return false;
          ep->Close();
          co_return true;
        }
        co_return co_await SendRoutingMessage(discard, r);
      }
    }
    co_return co_await SendRoutingMessage(discard, r);
  }

  runtime::Task<bool>
  TransitHop::HandleUpdateExitVerifyMessage(
      const llarp::routing::UpdateExitVerifyMessage& msg, AbstractRouter* r)
  {
    (void)msg;
    (void)r;
    log::error(logcat, "unwarranted exit verify on {}", info);
    co_return false;
  }

  runtime::Task<bool>
  TransitHop::HandleUpdateExitMessage(
      const llarp::routing::UpdateExitMessage& msg, AbstractRouter* r)
  {
    auto ep = r->exitContext().FindEndpointForPath(msg.P);
    if (ep)
    {
      if (!msg.Verify(ep->PubKey()))
        co_return false;

      if (ep->UpdateLocalPath(info.rxID))
      {
        llarp::routing::UpdateExitVerifyMessage reply;
        reply.T = msg.T;
        reply.S = NextSeqNo();
        co_return co_await SendRoutingMessage(reply, r);
      }
    }
    // on fail tell message was discarded
    llarp::routing::DataDiscardMessage discard(info.rxID, msg.S);
    co_return co_await SendRoutingMessage(discard, r);
  }

  runtime::Task<bool>
  TransitHop::HandleRejectExitMessage(
      const llarp::routing::RejectExitMessage& msg, AbstractRouter* r)
  {
    (void)msg;
    (void)r;
    log::error(logcat, "{} got unwarranted RXM", info);
    co_return false;
  }

  runtime::Task<bool>
  TransitHop::HandleGrantExitMessage(const llarp::routing::GrantExitMessage& msg, AbstractRouter* r)
  {
    (void)msg;
    (void)r;
    log::error(logcat, "{} got unwarranted GXM", info);
    co_return false;
  }

  runtime::Task<bool>
  TransitHop::HandleTransferTrafficMessage(
      const llarp::routing::TransferTrafficMessage& msg, AbstractRouter* r)
  {
    auto endpoint = r->exitContext().FindEndpointForPath(info.rxID);
    if (endpoint)
    {
      bool sent = true;
      for (const auto& pkt : msg.X)
      {
        // check short packet buffer
        if (pkt.size() <= 8)
          continue;
        auto counter = llarp::load_big_to_host<uint64_t>(pkt.data());
        std::vector<byte_t> buf{pkt.data() + 8, pkt.data() + pkt.size()};
        if (IsTunnelECNMarked(msg.tunnel_flags))
        {
          net::IPPacket ip{std::move(buf)};
          if (not ip.ApplyTunnelECN(true))
            continue;
          buf = ip.steal();
        }
        sent = endpoint->QueueOutboundTraffic(info.rxID, std::move(buf), counter, msg.protocol)
            and sent;
      }
      co_return sent;
    }

    log::error(logcat, "No exit endpoint on {}", info);
    // discarded
    llarp::routing::DataDiscardMessage discard(info.rxID, msg.S);
    co_return co_await SendRoutingMessage(discard, r);
  }

  runtime::Task<bool>
  TransitHop::HandlePathTransferMessage(
      const llarp::routing::PathTransferMessage& msg, AbstractRouter* r)
  {
    auto path = r->pathContext().GetPathForTransfer(msg.P);
    llarp::routing::DataDiscardMessage discarded{msg.P, msg.S};
    if (path == nullptr || msg.T.F != info.txID)
    {
      co_return co_await SendRoutingMessage(discarded, r);
    }
    if (not co_await path->SendRoutingMessageWithFlags(msg.T, r, msg.tunnel_flags))
      co_return co_await SendRoutingMessage(discarded, r);
    co_return true;
  }

  std::string
  TransitHop::ToString() const
  {
    return fmt::format(
        "[TransitHop {} started={} lifetime={}", info, started.count(), lifetime.count());
  }

  void
  TransitHop::Stop()
  {}

  void
  TransitHop::SetSelfDestruct()
  {
    destroy = true;
  }

  void
  TransitHop::QueueDestroySelf(AbstractRouter* /*r*/)
  {
    auto& actor = owningActor();
    actor.dispatch([self = shared_from_this()] { self->SetSelfDestruct(); });
  }

  bool
  operator==(const TransitHopInfo& lhs, const TransitHopInfo& rhs)
  {
    return std::tie(lhs.txID, lhs.rxID, lhs.upstream, lhs.downstream)
        == std::tie(rhs.txID, rhs.rxID, rhs.upstream, rhs.downstream);
  }

  bool
  operator!=(const TransitHopInfo& lhs, const TransitHopInfo& rhs)
  {
    return !(lhs == rhs);
  }

  bool
  operator<(const TransitHopInfo& lhs, const TransitHopInfo& rhs)
  {
    return std::tie(lhs.txID, lhs.rxID, lhs.upstream, lhs.downstream)
        < std::tie(rhs.txID, rhs.rxID, rhs.upstream, rhs.downstream);
  }
}  // namespace llarp::path
