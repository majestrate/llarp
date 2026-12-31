#include <llarp/util/alloc.h>
#include <llarp/path/path.hpp>

#include <llarp/path/path_context.hpp>

#include <llarp/exit/exit_messages.hpp>
#include <llarp/link/i_link_manager.hpp>
#include <llarp/messages/discard.hpp>
#include <llarp/messages/relay_commit.hpp>
#include <llarp/messages/relay_status.hpp>
#include <llarp/net/ip_packet.hpp>
#include <llarp/serialize.hpp>
#include <llarp/path/pathbuilder.hpp>
#include <llarp/path/transit_hop.hpp>

#include <llarp/nodedb.hpp>
#include <llarp/profiling.hpp>
#include <llarp/router/abstractrouter.hpp>
#include <llarp/routing/dht_message.hpp>
#include <llarp/routing/path_latency_message.hpp>
#include <llarp/routing/transfer_traffic_message.hpp>
#include <llarp/service/protocol.hpp>
#include <llarp/util/buffer.hpp>
#include <llarp/util/fair_queue.hpp>
#include <llarp/util/logging.hpp>

#include <llarp/encoding/endian.hpp>

#include <deque>
#include <queue>
#include <algorithm>

namespace llarp::path
{
  static auto logcat = log::Cat("path");
  static constexpr llarp_time_t DownstreamDropWarnInterval = 5s;

  static void
  QueryPairHopStats(AbstractRouter* r, const RouterID& from, const RouterID& to)
  {
    auto& logicActor = r->logicActor();
    logicActor.dispatch([r, from, to] { return r->QueryHopStats(from, to); });
    logicActor.dispatch([r, from, to] { return r->QueryHopStats(to, from); });
  }

  Path::Path(
      const std::vector<RouterContact>& h,
      std::weak_ptr<PathSet> pathset,
      PathRole startingRoles,
      std::string shortName,
      runtime::Actor& actor)
      : m_PathSet{std::move(pathset)}
      , _role{startingRoles}
      , m_shortName{std::move(shortName)}
      , m_Actor{actor}

  {
    hops.resize(h.size());
    size_t hsz = h.size();
    for (size_t idx = 0; idx < hsz; ++idx)
    {
      hops[idx].rc = h[idx];
      do
      {
        Randomize(hops[idx].txID);
      } while (hops[idx].txID.IsZero());

      do
      {
        Randomize(hops[idx].rxID);
      } while (hops[idx].rxID.IsZero());
    }

    for (size_t idx = 0; idx < hsz - 1; ++idx)
    {
      hops[idx].txID = hops[idx + 1].rxID;
    }
    // initialize parts of the introduction
    intro.router = hops[hsz - 1].rc.pubkey;
    intro.pathID = hops[hsz - 1].txID;
    if (auto parent = m_PathSet.lock())
      EnterState(ePathBuilding, parent->Now());
  }

  runtime::Actor&
  Path::owningActor() const noexcept
  {
    return m_Actor;
  }

  PathRole
  Path::Role() const
  {
    return _role;
  }

  void
  Path::MarkActive(llarp_time_t now)
  {
    m_LastRecvMessage = std::max(now, m_LastRecvMessage);
  }

  bool
  Path::SupportsAllRoles(PathRole roles) const
  {
    return (_role & roles) == roles;
  }

  bool
  Path::SupportsAnyRoles(PathRole roles) const
  {
    // Intro paths and legacy role-0 paths can fill any role.
    if (_role == ePathRoleAny or SupportsAllRoles(ePathRoleIntro))
      return true;
    // DHT-only probe paths are not intro, exit, or hidden-service paths.
    if (roles == ePathRoleAny)
      return not SupportsAllRoles(ePathRoleDHT);
    return (_role & roles) != 0;
  }

  void
  Path::ClearRoles(PathRole roles)
  {
    _role &= ~roles;
  }

  PathStatus
  Path::Status() const
  {
    return _status;
  }

  llarp_time_t
  Path::LastRemoteActivityAt() const
  {
    return m_LastRecvMessage;
  }

  llarp_time_t
  Path::ExpireTime() const
  {
    return buildStarted + hops[0].lifetime;
  }

  bool
  Path::ExpiresSoon(llarp_time_t now, llarp_time_t dlt) const
  {
    return now >= (ExpireTime() - dlt);
  }

  Path::~Path()
  {
    InformExitResult(std::nullopt);
  }

  RouterID
  Path::Endpoint() const
  {
    return hops[hops.size() - 1].rc.pubkey;
  }

  PubKey
  Path::EndpointPubKey() const
  {
    return hops[hops.size() - 1].rc.pubkey;
  }

  PathID_t
  Path::TXID() const
  {
    return hops[0].txID;
  }

  PathID_t
  Path::RXID() const
  {
    return hops[0].rxID;
  }

  bool
  Path::IsReady() const
  {
    if (Expired(llarp::time_now_ms()))
      return false;
    return intro.latency > 0s && _status == ePathEstablished;
  }

  bool
  Path::IsEndpoint(const RouterID& r, const PathID_t& id) const
  {
    return hops[hops.size() - 1].rc.pubkey == r && hops[hops.size() - 1].txID == id;
  }

  RouterID
  Path::Upstream() const
  {
    return hops[0].rc.pubkey;
  }

  const std::string&
  Path::ShortName() const
  {
    return m_shortName;
  }

  std::string
  Path::HopsString() const
  {
    std::string hops_str;
    hops_str.reserve(hops.size() * 62);  // 52 for the pkey, 6 for .snode, 4 for the ' -> ' joiner
    for (const auto& hop : hops)
    {
      if (!hops.empty())
        hops_str += " -> ";
      hops_str += RouterID(hop.rc.pubkey).ToString();
    }
    return hops_str;
  }

  runtime::Task<bool>
  Path::HandleLRSM(uint64_t status, std::array<EncryptedFrame, 8>& frames, AbstractRouter* r)
  {
    uint64_t currentStatus = status;

    size_t index = 0;
    std::optional<RouterID> failedAt;
    while (index < hops.size())
    {
      if (!frames[index].DoDecrypt(hops[index].shared))
      {
        currentStatus = LR_StatusRecord::FAIL_DECRYPT_ERROR;
        failedAt = hops[index].rc.pubkey;
        break;
      }
      log::debug(logcat, "decrypted LRSM frame from {}", hops[index].rc.pubkey);

      auto raw = frames[index].Buffer().subspan(EncryptedFrameOverheadSize);
      auto buf = span_const_cast(raw);

      LR_StatusRecord record;
      // successful decrypt
      try
      {
        serialize::Decode(buf, record);
      }
      catch (const std::exception&)
      {
        log::warning(logcat, "malformed frame inside LRCM from {}", hops[index].rc.pubkey);
        currentStatus = LR_StatusRecord::FAIL_MALFORMED_RECORD;
        failedAt = hops[index].rc.pubkey;
        break;
      }
      log::debug(logcat, "Decoded LR Status Record from {}", hops[index].rc.pubkey);

      currentStatus = record.status;
      if ((record.status & LR_StatusRecord::SUCCESS) != LR_StatusRecord::SUCCESS)
      {
        if (record.status & LR_StatusRecord::FAIL_CONGESTION and index == 0)
        {
          // first hop building too fast
          failedAt = hops[index].rc.pubkey;
          break;
        }
        // failed at next hop
        if (index + 1 < hops.size())
        {
          failedAt = hops[index + 1].rc.pubkey;
        }
        break;
      }
      ++index;
    }

    auto& actor = owningActor();
    if ((currentStatus & LR_StatusRecord::SUCCESS) == LR_StatusRecord::SUCCESS)
    {
      log::debug(logcat, "LR_Status message processed, path build successful");
      auto self = shared_from_this();
      co_await actor.invoke(
          [this, r]() -> runtime::Task<void> { co_await HandlePathConfirmMessage(r); });
    }
    else
    {
      std::optional<size_t> failedIndex;
      if (failedAt)
      {
        log::warning(
            logcat,
            "{} build failed at {} status={} hops={}",
            Name(),
            *failedAt,
            LRStatusCodeToString(currentStatus),
            HopsString());
        for (size_t hopIdx = 0; hopIdx < hops.size(); ++hopIdx)
        {
          if (hops[hopIdx].rc.pubkey == *failedAt)
          {
            failedIndex = hopIdx;
            break;
          }
        }
        // failedAt is the hop that could not be reached, except first-hop
        // congestion and decrypt errors, which implicate the reporting hop.
        if (failedIndex and *failedIndex > 0)
        {
          const auto& prev = hops[*failedIndex - 1].rc.pubkey;
          if (currentStatus & LR_StatusRecord::FAIL_TIMEOUT)
            co_await r->routerProfiling().MarkPairTimeout(prev, *failedAt);
          else
            co_await r->routerProfiling().MarkPairFail(prev, *failedAt);
        }
        else
          co_await r->routerProfiling().MarkHopFail(*failedAt);
      }
      else
        co_await r->routerProfiling().MarkPathFail(*this);

      std::vector<RouterID> hopIDs;
      hopIDs.reserve(hops.size());
      for (const auto& hop : hops)
        hopIDs.emplace_back(hop.rc.pubkey);
      co_await r->RecordPathBuildFailure(hopIDs, failedAt);
      // Probe paths exist to fetch hop stats; a failed probe must not spawn more queries.
      if (not SupportsAllRoles(ePathRoleDHT))
      {
        if (failedIndex and *failedIndex > 0)
        {
          QueryPairHopStats(r, hops[*failedIndex - 1].rc.pubkey, hops[*failedIndex].rc.pubkey);
        }
        else if (failedIndex and *failedIndex == 0 and failedAt)
        {
          auto& logicActor = r->logicActor();
          logicActor.dispatch([r, id = *failedAt] { return r->QueryHopStats(id); });
        }
        else
        {
          auto& logicActor = r->logicActor();
          for (const auto& hop : hops)
            logicActor.dispatch([r, id = hop.rc.pubkey] { return r->QueryHopStats(id); });
        }
      }
      log::debug(logcat, "LR_Status message processed, path build failed");

      if (currentStatus & LR_StatusRecord::FAIL_TIMEOUT)
      {
        log::debug(logcat, "Path build failed due to timeout");
      }
      else if (currentStatus & LR_StatusRecord::FAIL_CONGESTION)
      {
        log::debug(logcat, "Path build failed due to congestion");
      }
      else if (currentStatus & LR_StatusRecord::FAIL_DEST_UNKNOWN)
      {
        log::debug(
            logcat,
            "Path build failed due to one or more nodes giving destination "
            "unknown");
      }
      else if (currentStatus & LR_StatusRecord::FAIL_DEST_INVALID)
      {
        log::debug(
            logcat,
            "Path build failed due to one or more nodes considered an "
            "invalid destination");
      }
      else if (currentStatus & LR_StatusRecord::FAIL_CANNOT_CONNECT)
      {
        log::debug(
            logcat,
            "Path build failed due to a node being unable to connect to the "
            "next hop");
      }
      else if (currentStatus & LR_StatusRecord::FAIL_MALFORMED_RECORD)
      {
        log::debug(
            logcat,
            "Path build failed due to a malformed record in the build status "
            "message");
      }
      else if (currentStatus & LR_StatusRecord::FAIL_DECRYPT_ERROR)
      {
        log::debug(
            logcat,
            "Path build failed due to a decrypt error in the build status "
            "message");
      }
      else
      {
        log::debug(logcat, "Path build failed for an unspecified reason");
      }
      RouterID edge{};
      if (failedAt)
        edge = *failedAt;
      auto self = shared_from_this();
      co_await actor.invoke([this, self, r, edge]() {
        EnterState(ePathFailed, r->Now());
        if (auto parent = m_PathSet.lock())
        {
          parent->HandlePathBuildFailedAt(self, edge);
        }
      });
    }

    // TODO: meaningful return value?
    co_return true;
  }  // namespace path

  void
  Path::EnterState(PathStatus st, llarp_time_t now)
  {
    if (st == ePathFailed)
    {
      _status = st;
      InformExitResult(std::nullopt);
      return;
    }
    if (st == ePathExpired)
    {
      InformExitResult(std::nullopt);
    }
    if (st == ePathExpired && _status == ePathBuilding)
    {
      _status = st;
      if (auto parent = m_PathSet.lock())
      {
        parent->HandlePathBuildTimeout(shared_from_this());
      }
    }
    else if (st == ePathBuilding)
    {
      log::info(logcat, "path {} is building", Name());
      buildStarted = now;
    }
    else if (st == ePathEstablished && _status == ePathBuilding)
    {
      log::info(logcat, "path {} is built, took {}", Name(), ToString(now - buildStarted));
    }
    else if (st == ePathTimeout && _status == ePathEstablished)
    {
      log::info(logcat, "path {} died", Name());
      _status = st;
      if (auto parent = m_PathSet.lock())
      {
        parent->HandlePathDied(shared_from_this());
      }
    }
    else if (st == ePathEstablished && _status == ePathTimeout)
    {
      log::info(logcat, "path {} reanimated", Name());
    }
    else if (st == ePathIgnore)
    {
      log::info(logcat, "path {} ignored", Name());
    }
    _status = st;
  }

  void
  Path::Rebuild()
  {
    if (auto parent = m_PathSet.lock())
    {
      std::vector<RouterContact> newHops;
      for (const auto& hop : hops)
        newHops.emplace_back(hop.rc);
      log::info(logcat, "{} rebuilding on {}", Name(), ShortName());
      parent->Build(newHops, Role());
    }
  }

  runtime::Task<bool>
  Path::SendLatencyMessage(AbstractRouter* r)
  {
    const auto now = r->Now();
    // send path latency test
    routing::PathLatencyMessage latency{};
    latency.T = randint();
    latency.S = NextSeqNo();
    m_LastLatencyTestID = latency.T;
    m_LastLatencyTestTime = now;
    log::debug(logcat, "{} send latency test id={}", Name(), latency.T);
    return SendRoutingMessage(latency, r);
  }

  runtime::Task<void>
  Path::Tick(llarp_time_t now, AbstractRouter* r)
  {
    if (Expired(now))
      co_return;

    m_LastRXRate = m_RXRate;
    m_LastTXRate = m_TXRate.exchange(0, std::memory_order_relaxed);

    m_RXRate = 0;

    if (_status == ePathBuilding)
    {
      if (buildStarted == 0s)
        co_return;
      if (now >= buildStarted)
      {
        const auto dlt = now - buildStarted;
        if (dlt >= path::build_timeout)
        {
          if (m_GotConfirm)
          {
            log::warning(
                logcat,
                "{} confirmed but latency test did not complete after {}",
                Name(),
                ToString(dlt));
          }
          else
          {
            log::warning(logcat, "{} waited for {} and no path was built", Name(), ToString(dlt));
          }
          EnterState(ePathExpired, now);
          co_return;
        }
      }
      if (m_LastLatencyTestID != 0 && now >= m_LastLatencyTestTime + 2s)
      {
        log::debug(logcat, "{} retrying initial latency test while building", Name());
        co_await SendLatencyMessage(r);
      }
      co_return;
    }
    // check to see if this path is dead
    if (_status == ePathEstablished)
    {
      auto& actor = owningActor();
      auto dlt = now - m_LastLatencyTestTime;
      if (dlt > path::latency_interval && m_LastLatencyTestID == 0)
      {
        co_await SendLatencyMessage(r);
        // latency test FEC
        actor.dispatch(
            [loop = r->loop(), self = shared_from_this(), router = r, &actor]()
                -> runtime::Task<void> {
              co_await loop->sleep(2s, actor);
              if (not actor.on_actor())
                co_return;
              if (self->m_LastLatencyTestID)
                co_await self->SendLatencyMessage(router);
            });
        co_return;
      }
      dlt = now - m_LastRecvMessage;
      if (dlt >= path::alive_timeout)
      {
        log::warning(logcat, "{} waited for {} and path looks dead", Name(), ToString(dlt));
        // Probe paths must not mark investigated hops timed out.
        if (not SupportsAllRoles(ePathRoleDHT))
        {
          co_await r->routerProfiling().MarkPathTimeout(*this);
          co_await actor.invoke([this, now]() { EnterState(ePathTimeout, now); });
          co_return;
        }
        EnterState(ePathTimeout, now);
      }
    }
    if (_status == ePathIgnore and now - m_LastRecvMessage >= path::alive_timeout)
    {
      // clean up this path as we dont use it anymore
      EnterState(ePathExpired, now);
    }
  }

  runtime::Task<void>
  Path::HandleAllUpstream(std::vector<RelayUpstreamMessage> msgs, AbstractRouter* r)
  {
    auto self = shared_from_this();
    std::vector<const ILinkMessage*> batch;
    batch.reserve(msgs.size());
    uint64_t tx_bytes = 0;
    for (const auto& msg : msgs)
    {
      tx_bytes += msg.X.size();
      batch.push_back(&msg);
    }
    m_TXRate.fetch_add(tx_bytes, std::memory_order_relaxed);
    co_await r->QueueManyToOrQueue(Upstream(), batch);
  }

  void
  PathWorker::UpstreamWork(size_t shard_idx)
  {
    auto& queue = *m_UpstreamShards[shard_idx];
    auto process = [this](auto& item) -> bool {
      auto& ev = item.ev;
      auto path = item.path.lock();
      if (not path)
        return false;

      const std::span<byte_t> buf(ev.payload);
      TunnelNonce n = ev.nonce;
      for (const auto& hop : path->hops)
      {
        CryptoManager::instance()->xchacha20(buf, hop.shared, n);
        n = XorTunnelNonce(n, hop.nonceXOR, ev.version);
      }
      RelayUpstreamMessage msg;
      msg.version = ev.version;
      msg.X = std::move(ev.payload);
      msg.Y = ev.nonce;
      NormalizeTunnelNonce(msg.Y, ev.version);
      msg.pathid = path->TXID();
      msg.priority = item.priority;
      msg.flow_key = item.flow_key;
      return m_UpstreamGather.tryPushBack(std::make_pair(std::move(item.path), std::move(msg)))
          == thread::QueueReturn::Success;
    };

    while (auto maybe = queue.popFrontOrDisabled())
    {
      bool pushed = process(*maybe);
      size_t count = 1;
      while (count < 64)
      {
        auto next = queue.tryPopFront();
        if (not next)
          break;
        pushed = process(*next) or pushed;
        ++count;
      }
      if (pushed)
        TriggerWakeup();
    }
  }

  void
  PathWorker::SubmitUpstream(
      std::weak_ptr<Path> path,
      IHopHandler::TrafficEvent_t ev,
      uint16_t priority,
      uint64_t flow_key)
  {
    m_UpstreamInFlight.fetch_add(1, std::memory_order_seq_cst);
    const size_t num_shards = m_NumUpstreamShards.load(std::memory_order_seq_cst);
    if (num_shards != 0)
    {
      if (auto locked = path.lock())
      {
        size_t shard = locked->m_UpstreamShard.load(std::memory_order_relaxed);
        if (shard == Path::UnassignedShard)
        {
          static std::atomic<size_t> nextUpstreamShard{0};
          const size_t picked = nextUpstreamShard.fetch_add(1, std::memory_order_relaxed);
          size_t expected = Path::UnassignedShard;
          if (locked->m_UpstreamShard.compare_exchange_strong(
                  expected, picked, std::memory_order_relaxed))
            shard = picked;
          else
            shard = expected;
        }
        auto& queue = *m_UpstreamShards[shard % num_shards];
        queue.tryPushBack(
            UpstreamItem{
                .path = std::move(path),
                .ev = std::move(ev),
                .priority = priority,
                .flow_key = flow_key});
      }
    }
    m_UpstreamInFlight.fetch_sub(1, std::memory_order_release);
  }

  void
  PathWorker::SubmitDownstream(std::weak_ptr<Path> path, IHopHandler::TrafficEvent_t ev)
  {
    m_DownstreamInFlight.fetch_add(1, std::memory_order_seq_cst);
    const size_t num_shards = m_NumDownstreamShards.load(std::memory_order_seq_cst);
    if (num_shards != 0)
    {
      if (auto locked = path.lock())
      {
        size_t shard = locked->m_DownstreamShard.load(std::memory_order_relaxed);
        if (shard == Path::UnassignedShard)
        {
          static std::atomic<size_t> nextDownstreamShard{0};
          const size_t picked = nextDownstreamShard.fetch_add(1, std::memory_order_relaxed);
          size_t expected = Path::UnassignedShard;
          if (locked->m_DownstreamShard.compare_exchange_strong(
                  expected, picked, std::memory_order_relaxed))
            shard = picked;
          else
            shard = expected;
        }
        auto& queue = *m_DownstreamShards[shard % num_shards];
        queue.tryPushBack(std::make_pair(std::move(path), std::move(ev)));
      }
    }
    m_DownstreamInFlight.fetch_sub(1, std::memory_order_release);
  }

  PathWorker::PathWorker(PathContext& ctx, runtime::Actor& actor)
      : m_UpstreamGather{queue_size}
      , m_DownstreamGather{queue_size}
      , m_PathContext{ctx}
      , m_Actor{actor}
  {}

  void
  PathWorker::TriggerWakeup()
  {
    if (not m_WakeupScheduled.exchange(true, std::memory_order_seq_cst))
      m_Actor.dispatch([this] { return WakeupLoop(); });
  }

  runtime::Task<void>
  PathWorker::WakeupLoop()
  {
    struct WakeupGuard
    {
      std::atomic<bool>& flag;
      bool active{true};
      ~WakeupGuard() noexcept
      {
        if (active)
          flag.store(false, std::memory_order_seq_cst);
      }
    } guard{.flag = m_WakeupScheduled};

    while (true)
    {
      try
      {
        co_await Wakeup();
      }
      catch (const std::exception& e)
      {
        log::error(logcat, "path wakeup loop failed: {}", e.what());
      }
      catch (...)
      {
        log::error(logcat, "path wakeup loop failed with non-standard exception");
      }
      m_WakeupScheduled.store(false, std::memory_order_seq_cst);
      guard.active = false;
      if (not m_Actor.running() or (m_UpstreamGather.empty() and m_DownstreamGather.empty()))
        co_return;
      if (m_WakeupScheduled.exchange(true, std::memory_order_seq_cst))
        co_return;
      guard.active = true;
    }
  }

  PathWorker::~PathWorker()
  {
    Stop();
  }

  void
  PathWorker::Stop()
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
    for (auto& th : m_Workers)
    {
      if (th.joinable())
        th.join();
    }
    m_Workers.clear();
  }

  void
  PathWorker::Start(size_t upstream_threads, size_t downstream_threads)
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
      m_UpstreamShards.emplace_back(std::make_unique<UpstreamSubmitQueue_t>(queue_size));

    m_DownstreamShards.reserve(downstream_threads);
    for (size_t i = 0; i < downstream_threads; ++i)
      m_DownstreamShards.emplace_back(std::make_unique<DownstreamSubmitQueue_t>(queue_size));

    m_NumUpstreamShards.store(m_UpstreamShards.size(), std::memory_order_release);
    m_NumDownstreamShards.store(m_DownstreamShards.size(), std::memory_order_release);

    m_Workers.reserve(upstream_threads + downstream_threads);
    for (size_t i = 0; i < upstream_threads; ++i)
    {
      m_Workers.emplace_back([self = this, i]() {
        util::SetThreadName("llarp-up");
        self->UpstreamWork(i);
      });
    }
    for (size_t i = 0; i < downstream_threads; ++i)
    {
      m_Workers.emplace_back([self = this, i]() {
        util::SetThreadName("llarp-down");
        self->DownstreamWork(i);
      });
    }
  }

  void
  Path::DecayFilters(llarp_time_t now)
  {
    m_UpstreamReplayFilter.Decay(now);
  }

  void
  Path::DecayDownstreamFilter(llarp_time_t now)
  {
    m_DownstreamReplayFilter.Decay(now);
  }

  bool
  Path::SupportsRelayECN() const noexcept
  {
    if (hops.empty())
      return false;
    return std::ranges::all_of(hops, [](const auto& hop) { return hop.rc.SupportsRelayECN(); });
  }

  uint64_t
  Path::RelayMessageVersion() const noexcept
  {
    return SupportsRelayECN() ? RELAY_VERSION_ECN : RELAY_VERSION_LEGACY;
  }

  runtime::Task<bool>
  Path::HandleUpstream(std::vector<byte_t> X, TunnelNonce Y, AbstractRouter* r, uint64_t version)
  {
    auto self = shared_from_this();
    auto& actor = owningActor();
    co_return co_await actor.invoke([this, X = std::move(X), Y, r, version]() mutable -> bool {
      if (not m_UpstreamReplayFilter.Insert(ReplayFilterNonce(Y, version)))
        return false;
      TrafficEvent_t pkt{.payload = std::move(X), .nonce = Y, .version = version};
      r->pathWorker().SubmitUpstream(weak_from_this(), std::move(pkt));
      return true;
    });
  }

  // handle data in downstream direction
  runtime::Task<bool>
  Path::HandleDownstream(std::vector<byte_t> X, TunnelNonce Y, AbstractRouter* r, uint64_t version)
  {
    auto& logicActor = r->logicActor();
    if (logicActor.on_actor())
    {
      if (not m_DownstreamReplayFilter.Insert(ReplayFilterNonce(Y, version)))
        return runtime::make_ready_task(false);
      TrafficEvent_t pkt{.payload = std::move(X), .nonce = Y, .version = version};
      r->pathWorker().SubmitDownstream(weak_from_this(), std::move(pkt));
      return runtime::make_ready_task(true);
    }
    return logicActor.invoke(
        [self = shared_from_this(),
         payload = std::move(X),
         nonce = Y,
         router = r,
         ver = version]() mutable -> bool {
          if (not self->m_DownstreamReplayFilter.Insert(ReplayFilterNonce(nonce, ver)))
            return false;
          TrafficEvent_t pkt{.payload = std::move(payload), .nonce = nonce, .version = ver};
          router->pathWorker().SubmitDownstream(self->weak_from_this(), std::move(pkt));
          return true;
        });
  }

  /// how long we wait for a path to become active again after it times out
  constexpr auto PathReanimationTimeout = 45s;

  bool
  Path::GotConfirm() const noexcept
  {
    return m_GotConfirm;
  }

  bool
  Path::Expired(llarp_time_t now) const
  {
    if (_status == ePathFailed)
      return true;
    if (_status == ePathBuilding)
      return false;
    if (_status == ePathTimeout)
    {
      return now >= m_LastRecvMessage + PathReanimationTimeout;
    }
    if (_status == ePathEstablished or _status == ePathIgnore)
    {
      return now >= ExpireTime();
    }
    return true;
  }

  std::string
  Path::Name() const
  {
    return fmt::format("TX={} RX={}", TXID(), RXID());
  }

  void
  PathWorker::DownstreamWork(size_t shard_idx)
  {
    auto& queue = *m_DownstreamShards[shard_idx];
    auto process = [this](auto& item) -> bool {
      auto& ev = item.second;
      auto path = item.first.lock();
      if (not path)
        return false;

      const std::span<byte_t> buf(ev.payload);

      auto pair = std::make_pair(std::move(item.first), RelayDownstreamMessage{});
      auto& msg = pair.second;
      msg.version = ev.version;
      msg.Y = ev.nonce;
      for (const auto& hop : path->hops)
      {
        msg.Y = XorTunnelNonce(msg.Y, hop.nonceXOR, ev.version);
        CryptoManager::instance()->xchacha20(buf, hop.shared, msg.Y);
      }
      msg.X = std::move(ev.payload);
      return m_DownstreamGather.tryPushBack(std::move(pair)) == thread::QueueReturn::Success;
    };

    while (auto maybe = queue.popFrontOrDisabled())
    {
      bool pushed = process(*maybe);
      size_t count = 1;
      while (count < 64)
      {
        auto next = queue.tryPopFront();
        if (not next)
          break;
        pushed = process(*next) or pushed;
        ++count;
      }
      if (pushed)
        TriggerWakeup();
    }
  }

  runtime::Task<void>
  PathWorker::Wakeup()
  {
    static constexpr size_t MaxBatchQuantum = 4;

    std::unordered_map<Path_ptr, std::vector<RelayUpstreamMessage>> upstreams;
    while (auto maybe = m_UpstreamGather.tryPopFront())
    {
      if (auto ptr = maybe->first.lock())
      {
        upstreams[ptr].emplace_back(std::move(maybe->second));
      }
    }
    std::unordered_map<Path_ptr, std::vector<RelayDownstreamMessage>> downstreams;
    while (auto maybe = m_DownstreamGather.tryPopFront())
    {
      if (auto ptr = maybe->first.lock())
      {
        downstreams[ptr].emplace_back(std::move(maybe->second));
      }
    }

    auto* router = m_PathContext.Router();

    if (upstreams.size() == 1)
    {
      auto& [path, msgs] = *upstreams.begin();
      co_await path->HandleAllUpstream(std::move(msgs), router);
    }
    else if (upstreams.size() > 1)
    {
      struct UpBucket
      {
        PathID_t key{};
        Path_ptr path;
        std::vector<RelayUpstreamMessage> msgs;
        size_t idx{0};
      };
      std::vector<UpBucket> buckets;
      buckets.reserve(upstreams.size());
      for (auto& [path, msgs] : upstreams)
      {
        buckets.push_back(UpBucket{.key = path->RXID(), .path = path, .msgs = std::move(msgs)});
      }
      std::vector<std::pair<Path_ptr, std::vector<RelayUpstreamMessage>>> slices;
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
            slices.emplace_back(b.path, std::move(chunk));
            return b.idx < b.msgs.size();
          });
      for (auto& [path, chunk] : slices)
      {
        co_await path->HandleAllUpstream(std::move(chunk), router);
      }
    }

    if (downstreams.size() == 1)
    {
      auto& [path, msgs] = *downstreams.begin();
      auto& pathActor = path->owningActor();
      pathActor.dispatch([p = path, batch = std::move(msgs), router]() mutable {
        p->EnqueueDownstreamChunk(std::move(batch), router);
      });
    }
    else if (downstreams.size() > 1)
    {
      struct DownBucket
      {
        PathID_t key{};
        Path_ptr path;
        std::vector<RelayDownstreamMessage> msgs;
        size_t idx{0};
      };
      std::vector<DownBucket> buckets;
      buckets.reserve(downstreams.size());
      for (auto& [path, msgs] : downstreams)
      {
        buckets.push_back(DownBucket{.key = path->RXID(), .path = path, .msgs = std::move(msgs)});
      }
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
            auto& pathActor = b.path->owningActor();
            pathActor.dispatch([p = b.path, batch = std::move(chunk), router]() mutable {
              p->EnqueueDownstreamChunk(std::move(batch), router);
            });
            return b.idx < b.msgs.size();
          });
    }
  }

  void
  Path::EnqueueDownstreamChunk(std::vector<RelayDownstreamMessage> msgs, AbstractRouter* r)
  {
    auto& actor = owningActor();
    if (msgs.empty() or not actor.running())
      return;
    if (m_PendingDownstreamChunks.size() >= MaxPendingDownstreamChunks)
    {
      m_PendingDownstreamChunks.pop_front();
      ++m_DroppedDownstreamChunks;
      const auto now = r ? r->Now() : time_now_ms();
      if (m_LastDownstreamDropWarn == 0s
          or now >= m_LastDownstreamDropWarn + DownstreamDropWarnInterval)
      {
        log::warning(
            logcat,
            "{} pending downstream queue full ({}), dropped {} oldest chunk(s)",
            Name(),
            MaxPendingDownstreamChunks,
            m_DroppedDownstreamChunks);
        m_DroppedDownstreamChunks = 0;
        m_LastDownstreamDropWarn = now;
      }
    }
    m_PendingDownstreamChunks.emplace_back(std::move(msgs));
    if (m_DrainingDownstream)
      return;
    m_DrainingDownstream = true;
    actor.dispatch([self = shared_from_this(), r]() { return self->DrainDownstreamChunks(r); });
  }

  runtime::Task<void>
  Path::DrainDownstreamChunks(AbstractRouter* r)
  {
    auto self = shared_from_this();
    struct DrainGuard
    {
      bool& flag;
      ~DrainGuard() noexcept
      {
        flag = false;
      }
    } guard{m_DrainingDownstream};

    auto& actor = owningActor();
    co_await actor.invoke([this, r, &actor]() -> runtime::Task<void> {
      while (not m_PendingDownstreamChunks.empty())
      {
        auto chunk = std::move(m_PendingDownstreamChunks.front());
        m_PendingDownstreamChunks.pop_front();
        try
        {
          co_await HandleAllDownstream(std::move(chunk), r);
        }
        catch (const std::exception& e)
        {
          log::error(logcat, "{} failed to handle downstream chunk: {}", Name(), e.what());
        }
        catch (...)
        {
          log::error(
              logcat, "{} failed to handle downstream chunk with non-standard exception", Name());
        }
        if (not actor.running())
          break;
        try
        {
          if (not co_await actor.invoke([] { return true; }))
            break;
        }
        catch (const runtime::ActorNotRunning&)
        {
          break;
        }
        if (not m_PendingDownstreamChunks.empty() and actor.running())
        {
          try
          {
            // Yield to the back of owningActor()'s mailbox between chunks so sibling paths
            // sharing the same actor get fair round-robin turns while this path preserves
            // strict per-path packet order.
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
    });
  }

  runtime::Task<void>
  Path::HandleAllDownstream(std::vector<RelayDownstreamMessage> msgs, AbstractRouter* r)
  {
    auto self = shared_from_this();
    auto& actor = owningActor();
    co_await actor.invoke([this, msgs = std::move(msgs), r, &actor]() -> runtime::Task<void> {
      bool handled_any = false;
      for (const auto& msg : msgs)
      {
        const std::span<const byte_t> buf{msg.X.data(), msg.X.size()};
        const byte_t tunnel_flags = msg.Flags();
        m_RXRate += buf.size();
        bool handled = false;
        try
        {
          handled = co_await HandleRoutingMessage(buf, r, tunnel_flags);
        }
        catch (const std::exception& e)
        {
          log::error(logcat, "{} exception handling inbound routing message: {}", Name(), e.what());
        }
        catch (...)
        {
          log::error(logcat, "{} non-standard exception handling inbound routing message", Name());
        }
        try
        {
          if (not co_await actor.invoke([this, handled, r]() {
                if (handled)
                  m_LastRecvMessage = r->Now();
                return true;
              }))
            co_return;
        }
        catch (const runtime::ActorNotRunning&)
        {
          co_return;
        }
        if (handled)
          handled_any = true;
        else
          DumpBuffer(buf);
      }
      if (handled_any)
        r->TriggerPump();
    });
  }

  runtime::Task<bool>
  Path::HandleRoutingMessage(std::span<const byte_t> buf, AbstractRouter* r, byte_t tunnel_flags)
  {
    if (not co_await r->ParseRoutingMessageBuffer(buf, this, RXID(), tunnel_flags))
    {
      log::warning(logcat, "Failed to parse inbound routing message");
      co_return false;
    }
    co_return true;
  }

  runtime::Task<bool>
  Path::HandleUpdateExitVerifyMessage(
      const routing::UpdateExitVerifyMessage& msg, AbstractRouter* r)
  {
    (void)r;
    auto parent = m_PathSet.lock();
    if (!parent)
      co_return false;
    if (m_UpdateExitTX && msg.T == m_UpdateExitTX)
    {
      co_return parent->HandlePathExitUpdated(shared_from_this());
    }
    if (m_CloseExitTX && msg.T == m_CloseExitTX)
    {
      co_return parent->HandlePathExitClosed(shared_from_this());
    }
    co_return false;
  }

  bool
  Path::EncodeRoutingMessage(
      const routing::IMessage& msg, std::vector<byte_t>& payload, TunnelNonce& nonce)
  {
    // should help prevent bad paths with uninitialized members
    // FIXME: Why would we get uninitialized IMessages?
    if (msg.version != llarp::constants::proto_version)
      return false;
    std::array<byte_t, MAX_LINK_MSG_SIZE / 2> tmp;
    auto buf_storage = std::span<byte_t>(tmp);
    auto buf = buf_storage;
    try
    {
      serialize::Encode(buf, msg);
    }
    catch (const std::exception&)
    {
      log::error(logcat, "Bencode failed");
      DumpBuffer(buf);
      return false;
    }
    // make nonce
    Randomize(nonce);
    buf = llarp::span_consumed(buf_storage, buf);
    // pad to nearest pad_size bytes, matching transit hops
    auto dlt = buf.size() % pad_size;
    if (dlt)
    {
      dlt = pad_size - dlt;
      if (buf.size() + dlt > buf_storage.size())
        return false;
      CryptoManager::instance()->randbytes(buf_storage.data() + buf.size(), dlt);
      buf = buf_storage.first(buf.size() + dlt);
    }
    payload.assign(buf.begin(), buf.end());
    return true;
  }

  bool
  Path::SubmitEncodedUpstream(
      std::vector<byte_t> payload,
      TunnelNonce nonce,
      AbstractRouter* r,
      uint16_t priority,
      uint64_t flow_key)
  {
    if (not IsReady())
      return false;
    const uint64_t relay_ver = RelayMessageVersion();
    if (not m_UpstreamReplayFilter.Insert(ReplayFilterNonce(nonce, relay_ver)))
      return false;
    r->pathWorker().SubmitUpstream(
        weak_from_this(),
        TrafficEvent_t{.payload = std::move(payload), .nonce = nonce, .version = relay_ver},
        priority,
        flow_key);
    return true;
  }

  runtime::Task<bool>
  Path::SendRoutingMessage(const routing::IMessage& msg, AbstractRouter* r)
  {
    return SendRoutingMessageWithFlags(msg, r, 0);
  }

  runtime::Task<bool>
  Path::SendRoutingMessageWithFlags(
      const routing::IMessage& msg, AbstractRouter* r, byte_t tunnel_flags)
  {
    std::vector<byte_t> payload;
    TunnelNonce N{};
    if (not EncodeRoutingMessage(msg, payload, N))
      return runtime::make_ready_task(false);
    const uint64_t relay_ver = RelayMessageVersion();
    if (IsTunnelECNVersion(relay_ver))
      SetTunnelNonceFlags(N, tunnel_flags);
    log::debug(
        logcat,
        "send routing message {} with {} bytes to endpoint {}",
        msg.S,
        payload.size(),
        Endpoint());
    return HandleUpstream(std::move(payload), N, r, relay_ver);
  }

  runtime::Task<bool>
  Path::HandlePathTransferMessage(
      const routing::PathTransferMessage& /*msg*/, AbstractRouter* /*r*/)
  {
    log::warning(logcat, "unwarranted path transfer message on tx={} rx={}", TXID(), RXID());
    return runtime::make_ready_task(false);
  }

  runtime::Task<bool>
  Path::HandleDataDiscardMessage(const routing::DataDiscardMessage& msg, AbstractRouter* r)
  {
    MarkActive(r->Now());
    if (auto parent = m_PathSet.lock())
      co_return parent->HandlePathDataDrop(shared_from_this(), msg.P, msg.S);
    co_return true;
  }

  runtime::Task<bool>
  Path::HandlePathConfirmMessage(AbstractRouter* r)
  {
    log::debug(logcat, "Path Build Confirm, path: {}", ShortName());
    const auto now = llarp::time_now_ms();
    if (_status == ePathBuilding)
    {
      // finish initializing introduction
      intro.expiresAt = buildStarted + hops[0].lifetime;
      m_GotConfirm = true;
      auto& actor = owningActor();
      const auto upstream =
          co_await actor.invoke([this]() -> std::optional<RouterID> { return Upstream(); });
      if (not upstream)
        co_return false;

      // persist session with upstream router until the path is done
      co_await r->PersistSessionUntil(*upstream, intro.expiresAt);
      co_return co_await actor.invoke([this, r, now]() -> runtime::Task<bool> {
        MarkActive(now);
        co_await SendLatencyMessage(r);
        co_return true;
      });
    }
    log::warning(logcat, "got unwarranted path confirm message on tx={} rx={}", RXID(), RXID());
    co_return false;
  }

  runtime::Task<bool>
  Path::HandlePathConfirmMessage(const routing::PathConfirmMessage& /*msg*/, AbstractRouter* r)
  {
    co_return co_await HandlePathConfirmMessage(r);
  }

  runtime::Task<bool>
  Path::HandleHiddenServiceFrame(service::ProtocolFrame&& frame)
  {
    if (auto parent = m_PathSet.lock())
    {
      if (_status != ePathIgnore)
        MarkActive(parent->Now());
      auto self = shared_from_this();
      auto& actor = owningActor();
      if (actor.on_actor())
        return runtime::make_ready_task(
            parent->HandlePathHiddenServiceFrameFast(std::move(self), std::move(frame)));
      return parent->HandlePathHiddenServiceFrame(std::move(self), std::move(frame));
    }
    return runtime::make_ready_task(false);
  }

  template <typename Samples_t>
  static llarp_time_t
  computeLatency(const Samples_t& samps)
  {
    llarp_time_t mean = 0s;
    if (samps.empty())
      return mean;
    for (const auto& samp : samps)
      mean += samp;
    return mean / samps.size();
  }

  constexpr auto MaxLatencySamples = 8;

  runtime::Task<bool>
  Path::HandlePathLatencyMessage(const routing::PathLatencyMessage& msg, AbstractRouter* r)
  {
    const auto now = r->Now();
    MarkActive(now);
    if (m_LastLatencyTestID and msg.L == m_LastLatencyTestID)
    {
      m_LatencySamples.emplace_back(now - m_LastLatencyTestTime);

      while (m_LatencySamples.size() > MaxLatencySamples)
        m_LatencySamples.pop_front();

      intro.latency = computeLatency(m_LatencySamples);
      m_LastLatencyTestID = 0;
      const bool wasBuilding = (_status == ePathBuilding);
      EnterState(ePathEstablished, now);
      if (wasBuilding)
      {
        if (auto parent = m_PathSet.lock())
          parent->HandlePathBuilt(shared_from_this());
      }
      else if (not SupportsAllRoles(ePathRoleDHT))
      {
        co_await r->routerProfiling().MarkPathHealthy(*this);
        auto& actor = owningActor();
        try
        {
          if (not co_await actor.invoke([] { return true; }))
            co_return false;
        }
        catch (const runtime::ActorNotRunning&)
        {
          co_return false;
        }
      }
    }
    co_return true;
  }

  /// this is the Client's side of handling a DHT message. it's handled
  /// in-place.
  runtime::Task<bool>
  Path::HandleDHTMessage(const dht::IMessage& msg, AbstractRouter* r)
  {
    MarkActive(r->Now());
    routing::DHTMessage reply;
    if (not co_await msg.HandleMessage(r->dht(), reply.M))
      co_return false;
    auto& logicActor = r->logicActor();
    co_return co_await logicActor.invoke([this, &reply, r]() -> runtime::Task<bool> {
      if (reply.M.size())
        co_return co_await SendRoutingMessage(reply, r);
      co_return true;
    });
  }

  runtime::Task<bool>
  Path::HandleCloseExitMessage(const routing::CloseExitMessage& msg, AbstractRouter* /*r*/)
  {
    /// allows exits to close from their end
    if (SupportsAnyRoles(ePathRoleExit | ePathRoleSVC))
    {
      if (msg.Verify(EndpointPubKey()))
      {
        log::info(logcat, "{} had its exit closed", Name());
        _role &= ~ePathRoleExit;
        co_return true;
      }

      log::error(logcat, "{} CXM from exit with bad signature", Name());
    }
    else
      log::error(logcat, "{} unwarranted CXM", Name());
    co_return false;
  }

  runtime::Task<std::optional<llarp_time_t>>
  Path::ObtainExit(routing::ObtainExitMessage msg, AbstractRouter* r)
  {
    auto self = shared_from_this();
    auto& actor = owningActor();
    co_return co_await actor.invoke(
        [this, msg = std::move(msg), r, &actor]() mutable
            -> runtime::Task<std::optional<llarp_time_t>> {
          log::info(logcat, "{} sending exit request to {}", Name(), Endpoint());
          m_ExitObtainTX = msg.T;
          if (not co_await SendRoutingMessage(msg, r))
            co_return std::nullopt;
          co_return co_await actor.invoke([this]() -> runtime::Task<std::optional<llarp_time_t>> {
            if (_status == ePathFailed || _status == ePathExpired)
              co_return std::nullopt;

            co_return co_await runtime::Waiter<std::optional<llarp_time_t>>{
                .resolvers = m_ObtainExitResolvers};
          });
        });
  }

  runtime::Task<bool>
  Path::SendExitClose(const routing::CloseExitMessage& msg, AbstractRouter* r)
  {
    log::info(logcat, "{} closing exit to {}", Name(), Endpoint());
    // mark as not exit anymore
    _role &= ~ePathRoleExit;
    return SendRoutingMessage(msg, r);
  }

  runtime::Task<bool>
  Path::HandleObtainExitMessage(const routing::ObtainExitMessage& msg, AbstractRouter* r)
  {
    (void)msg;
    (void)r;
    log::error(logcat, "{} got unwarranted OXM", Name());
    co_return false;
  }

  runtime::Task<bool>
  Path::HandleUpdateExitMessage(const routing::UpdateExitMessage& msg, AbstractRouter* r)
  {
    (void)msg;
    (void)r;
    log::error(logcat, "{} got unwarranted UXM", Name());
    co_return false;
  }

  runtime::Task<bool>
  Path::HandleRejectExitMessage(const routing::RejectExitMessage& msg, AbstractRouter* r)
  {
    if (m_ExitObtainTX && msg.T == m_ExitObtainTX)
    {
      if (!msg.Verify(EndpointPubKey()))
      {
        log::error(logcat, "{} RXM invalid signature", Name());
        co_return false;
      }
      log::info(logcat, "{} {} Rejected exit", Name(), Endpoint());
      MarkActive(r->Now());
      co_return InformExitResult(llarp_time_t(msg.B));
    }
    log::error(logcat, "{} got unwarranted RXM", Name());
    co_return false;
  }

  runtime::Task<bool>
  Path::HandleGrantExitMessage(const routing::GrantExitMessage& msg, AbstractRouter* r)
  {
    if (m_ExitObtainTX && msg.T == m_ExitObtainTX)
    {
      if (!msg.Verify(EndpointPubKey()))
      {
        log::error(logcat, "{} GXM signature failed", Name());
        co_return false;
      }
      // we now can send exit traffic
      _role |= ePathRoleExit;
      log::info(logcat, "{} {} Granted exit", Name(), Endpoint());
      MarkActive(r->Now());
      co_return InformExitResult(0s);
    }
    log::error(logcat, "{} got unwarranted GXM", Name());
    co_return false;
  }

  bool
  Path::InformExitResult(std::optional<llarp_time_t> B)
  {
    auto resolvers = std::exchange(m_ObtainExitResolvers, {});
    for (auto* resolver : resolvers)
      resolver->Resolve(B);
    return true;
  }

  runtime::Task<bool>
  Path::HandleTransferTrafficMessage(routing::TransferTrafficMessage& msg, AbstractRouter* r)
  {
    // check if we can handle exit data
    if (!SupportsAnyRoles(ePathRoleExit | ePathRoleSVC))
      co_return false;
    auto parent = m_PathSet.lock();
    if (!parent)
      co_return false;
    bool sent = msg.X.size() > 0;
    auto self = shared_from_this();
    for (const auto& pkt : msg.X)
    {
      if (pkt.size() <= 8)
        continue;
      auto counter = llarp::load_big_to_host<uint64_t>(pkt.data());
      std::span<const byte_t> ip_span{pkt.data() + 8, pkt.size() - 8};
      net::IPPacket marked_pkt;
      if (IsTunnelECNMarked(msg.tunnel_flags))
      {
        if (not marked_pkt.Load(ip_span) or not marked_pkt.ApplyTunnelECN(true))
          continue;
        ip_span = marked_pkt.ConstBuffer();
      }
      if (parent->HandlePathExitTraffic(self, ip_span, counter, msg.protocol))
      {
        MarkActive(r->Now());
        EnterState(ePathEstablished, r->Now());
      }
    }
    co_return sent;
  }

  size_t
  Path::Hash::operator()(const Path& p) const
  {
    const auto& tx = p.hops[0].txID;
    const auto& r = p.hops[0].upstream;
    size_t h = 0;
    for (const auto b : r)
      h ^= b;
    for (const auto b : tx)
      h ^= b;
    return h;
  }

  size_t
  Path::Ptr_Hash::operator()(const Path_ptr& p) const
  {
    if (p == nullptr)
      return 0;
    return Hash{}(*p);
  }

  size_t
  Path::Endpoint_Hash::operator()(const Path_ptr& p) const
  {
    if (p == nullptr)
      return 0;
    return std::hash<RouterID>{}(p->Endpoint());
  }

  bool
  Path::Endpoint_Equals::operator()(const Path_ptr& left, const Path_ptr& right) const
  {
    return left && right && left->Endpoint() == right->Endpoint();
  }

  bool
  Path::operator<(const Path& other) const
  {
    return hops < other.hops;
  }

  bool
  operator<(const PathHopConfig& lhs, const PathHopConfig& rhs)
  {
    return std::tie(lhs.txID, lhs.rxID, lhs.rc, lhs.upstream, lhs.lifetime)
        < std::tie(rhs.txID, rhs.rxID, rhs.rc, rhs.upstream, rhs.lifetime);
  }

}  // namespace llarp::path
