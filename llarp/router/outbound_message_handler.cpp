#include <llarp/util/alloc.h>
#include <llarp/router/outbound_message_handler.hpp>

#include <llarp/crypto/crypto.hpp>
#include <llarp/messages/link_message.hpp>
#include <llarp/messages/relay.hpp>
#include <llarp/router/router.hpp>
#include <llarp/runtime/completion_promise.hpp>
#include <llarp/constants/link_layer.hpp>
#include <llarp/serialize.hpp>
#include <llarp/util/splitmix64.hpp>
#include <algorithm>
#include <cmath>
#include <cstdlib>
#include <limits>
#include <unordered_set>

namespace llarp
{
  static auto logcat = log::Cat("router");

  namespace
  {
    byte_t
    GetRelayFlags(const ILinkMessage& msg) noexcept
    {
      if (const auto* up = dynamic_cast<const RelayUpstreamMessage*>(&msg))
        return up->Flags();
      if (const auto* down = dynamic_cast<const RelayDownstreamMessage*>(&msg))
        return down->Flags();
      return byte_t{0};
    }

    void
    SetRelayFlags(ILinkMessage& msg, byte_t flags) noexcept
    {
      if (auto* up = dynamic_cast<RelayUpstreamMessage*>(&msg))
        SetTunnelNonceFlags(up->Y, flags);
      else if (auto* down = dynamic_cast<RelayDownstreamMessage*>(&msg))
        SetTunnelNonceFlags(down->Y, flags);
    }
  }  // namespace

  void
  OutboundMessageHandler::TickScratch::clear() noexcept
  {
    noWaitBatches.clear();
    peerInflight.clear();
    stalledPeers.clear();
    peerBlockedLimit.clear();
    peerActiveCount.clear();
    peerActiveLoad.clear();
    activePathPeer.clear();
    underShareBurstUsed.clear();
    liveSessions.clear();
  }

  OutboundQueueStats
  OutboundMessageHandler::MessageQueueStats::Snapshot() const noexcept
  {
    return OutboundQueueStats{
        .queued = queued.load(std::memory_order_relaxed),
        .dropped = dropped.load(std::memory_order_relaxed),
        .tailDropped = tailDropped.load(std::memory_order_relaxed),
        .codelDropped = codelDropped.load(std::memory_order_relaxed),
        .codelEcnMarked = codelEcnMarked.load(std::memory_order_relaxed),
        .codelEcnEmitted = codelEcnEmitted.load(std::memory_order_relaxed),
        .codelEcnSuppressed = codelEcnSuppressed.load(std::memory_order_relaxed),
        .sent = sent.load(std::memory_order_relaxed),
        .backpressureStalls = backpressureStalls.load(std::memory_order_relaxed),
        .smallPacketProtected = smallPacketProtected.load(std::memory_order_relaxed),
        .queueWatermark = queueWatermark.load(std::memory_order_relaxed),
        .perTickMax = perTickMax.load(std::memory_order_relaxed),
        .numTicks = numTicks.load(std::memory_order_relaxed),
    };
  }

  bool
  OutboundMessageHandler::StatsLogState::MaybeUpdate(
      const OutboundQueueStats& stats, util::CoDelState::TimePoint now)
  {
    if (now < lastLogAt + 1s)
      return false;
    const bool changed = stats.dropped != dropped or stats.tailDropped != tailDropped
        or stats.codelDropped != codelDropped or stats.codelEcnMarked != codelEcnMarked
        or stats.codelEcnEmitted != codelEcnEmitted
        or stats.codelEcnSuppressed != codelEcnSuppressed
        or stats.backpressureStalls != backpressureStalls
        or stats.smallPacketProtected != smallPacketProtected;
    if (not changed)
      return false;
    lastLogAt = now;
    dropped = stats.dropped;
    tailDropped = stats.tailDropped;
    codelDropped = stats.codelDropped;
    codelEcnMarked = stats.codelEcnMarked;
    codelEcnEmitted = stats.codelEcnEmitted;
    codelEcnSuppressed = stats.codelEcnSuppressed;
    backpressureStalls = stats.backpressureStalls;
    smallPacketProtected = stats.smallPacketProtected;
    return true;
  }

  size_t
  OutboundMessageHandler::QueueKeyHash::operator()(const QueueKey& key) const noexcept
  {
    const size_t h1 = std::hash<PathID_t>{}(key.pathid);
    const size_t h2 = std::hash<uint64_t>{}(key.flowKey);
    return static_cast<size_t>(
        util::SplitMix64Combine(static_cast<uint64_t>(h1), static_cast<uint64_t>(h2)));
  }

  bool
  OutboundMessageHandler::FastMessageQueue::empty() const noexcept
  {
    return priority.empty() and bulk.empty();
  }

  size_t
  OutboundMessageHandler::FastMessageQueue::size() const noexcept
  {
    return priority.size() + bulk.size();
  }

  void
  OutboundMessageHandler::FastMessageQueue::push(MessageQueueEntry entry)
  {
    if (entry.priority > 0)
    {
      priority.push(std::move(entry));
      return;
    }
    if (bulk.empty() or entry.seqno >= bulk.back().seqno)
    {
      bulk.emplace_back(std::move(entry));
      return;
    }
    auto it = bulk.end();
    while (it != bulk.begin() and std::prev(it)->seqno > entry.seqno)
      --it;
    bulk.emplace(it, std::move(entry));
  }

  const OutboundMessageHandler::MessageQueueEntry&
  OutboundMessageHandler::FastMessageQueue::top() const noexcept
  {
    if (not priority.empty())
      return priority.top();
    return bulk.front();
  }

  OutboundMessageHandler::MessageQueueEntry
  OutboundMessageHandler::FastMessageQueue::pop_move()
  {
    if (not priority.empty())
    {
      auto entry = std::move(const_cast<MessageQueueEntry&>(priority.top()));
      priority.pop();
      return entry;
    }
    auto entry = std::move(bulk.front());
    bulk.pop_front();
    return entry;
  }

  void
  OutboundMessageHandler::FastMessageQueue::clear()
  {
    priority = MessageQueue{};
    bulk.clear();
  }

  using namespace std::chrono_literals;

  OutboundMessageHandler::OutboundMessageHandler(size_t maxQueueSize)
      : outboundQueue(maxQueueSize), recentlyRemovedPaths(5s)
  {}

  runtime::Task<SendStatus>
  OutboundMessageHandler::QueueMessage(const RouterID& remote, const ILinkMessage& msg)
  {
    // ILinkMessage is only valid for the duration of this call, so encode first.
    MessageQueueEntry ent;
    ent.router = remote;
    ent.pathid = msg.pathid;
    ent.flowKey = msg.pathid.IsZero() ? 0 : msg.flow_key;
    ent.priority = msg.Priority();
    ent.seqno = m_NextSeqNo.fetch_add(1, std::memory_order_relaxed);
    ent.enqueuedAt = util::CoDelState::Clock::now();

    std::array<byte_t, MAX_LINK_MSG_SIZE> linkmsg_buffer;
    if (not EncodeEntry(ent, msg, linkmsg_buffer))
    {
      return runtime::make_ready_task(SendStatus::Congestion);
    }

    return QueueEncodedMessage(std::move(ent));
  }

  runtime::Task<bool>
  OutboundMessageHandler::QueueMessageNoWait(const RouterID& remote, const ILinkMessage& msg)
  {
    const ILinkMessage* ptr = &msg;
    return QueueMessagesNoWait(remote, std::span<const ILinkMessage* const>{&ptr, 1});
  }

  runtime::Task<bool>
  OutboundMessageHandler::QueueMessagesNoWait(
      const RouterID& remote, std::span<const ILinkMessage* const> msgs)
  {
    if (msgs.empty())
      return runtime::make_ready_task(true);

    auto& ownActor = actor();
    if (ownActor.running() and ownActor.on_actor())
    {
      if (auto itr = m_SessionCache.find(remote); itr != m_SessionCache.end() and itr->second.link)
      {
        if (not itr->second.is_client.value_or(false)
            and not _router->rcLookupHandler().SessionIsAllowed(remote))
          return runtime::make_ready_task(false);

        const auto& link = itr->second.link;
        std::array<byte_t, MAX_LINK_MSG_SIZE> linkmsg_buffer;
        const auto now = util::CoDelState::Clock::now();
        bool all_queued = true;
        bool queued_any = false;
        size_t encoded_count = 0;
        for (const ILinkMessage* msg : msgs)
        {
          if (not msg)
            continue;
          if (recentlyRemovedPaths.Contains(msg->pathid))
          {
            ++encoded_count;
            all_queued = false;
            continue;
          }
          MessageQueueEntry ent;
          if (not EncodeEntry(ent, *msg, linkmsg_buffer))
            continue;
          ++encoded_count;

          ent.router = remote;
          ent.pathid = msg->pathid;
          ent.flowKey = msg->pathid.IsZero() ? 0 : msg->flow_key;
          ent.priority = msg->Priority();
          ent.seqno = m_NextSeqNo.fetch_add(1, std::memory_order_relaxed);
          ent.enqueuedAt = now;
          ent.link = link;
          if (EnqueueIntoPathQueue(std::move(ent)))
          {
            m_queueStats.queued++;
            queued_any = true;
          }
          else
          {
            all_queued = false;
          }
        }
        if (encoded_count == 0)
          return runtime::make_ready_task(false);
        if (queued_any)
          TriggerPump();
        return runtime::make_ready_task(queued_any and all_queued);
      }
    }

    std::vector<MessageQueueEntry> entries;
    entries.reserve(msgs.size());
    std::array<byte_t, MAX_LINK_MSG_SIZE> linkmsg_buffer;
    const auto now = util::CoDelState::Clock::now();

    for (const ILinkMessage* msg : msgs)
    {
      if (not msg)
        continue;
      MessageQueueEntry ent;
      if (not EncodeEntry(ent, *msg, linkmsg_buffer))
        continue;

      ent.router = remote;
      ent.pathid = msg->pathid;
      ent.flowKey = msg->pathid.IsZero() ? 0 : msg->flow_key;
      ent.priority = msg->Priority();
      ent.seqno = m_NextSeqNo.fetch_add(1, std::memory_order_relaxed);
      ent.enqueuedAt = now;
      entries.emplace_back(std::move(ent));
    }

    if (entries.empty())
      return runtime::make_ready_task(false);

    return QueueEncodedMessagesNoWait(remote, std::move(entries));
  }

  runtime::Task<bool>
  OutboundMessageHandler::QueueEncodedMessageNoWait(MessageQueueEntry ent)
  {
    const auto remote = ent.router;
    std::vector<MessageQueueEntry> entries;
    entries.emplace_back(std::move(ent));
    co_return co_await QueueEncodedMessagesNoWait(remote, std::move(entries));
  }

  runtime::Task<bool>
  OutboundMessageHandler::QueueEncodedMessagesNoWait(
      RouterID remote, std::vector<MessageQueueEntry> entries)
  {
    auto& ownActor = actor();
    bool all_queued = false;
    LinkLayer_ptr link;
    std::optional<bool> is_client;

    auto finish = [&]() -> bool {
      if (not is_client.value_or(false) and not _router->rcLookupHandler().SessionIsAllowed(remote))
        return false;

      if (link)
      {
        bool queued_any = false;
        for (auto& ent : entries)
        {
          ent.link = link;
          if (EnqueueIntoPathQueue(std::move(ent)))
          {
            m_queueStats.queued++;
            queued_any = true;
          }
          else
          {
            all_queued = false;
          }
        }
        if (queued_any)
        {
          TriggerPump();
        }
        return all_queued;
      }

      bool shouldCreateSession = false;
      size_t dropped = 0;
      {
        util::Lock l{_mutex};
        auto [queue_itr, is_new] = pendingSessionMessageQueues.emplace(remote, MessageQueue());
        for (auto& ent : entries)
        {
          if (queue_itr->second.size() >= MAX_PENDING_SESSION_QUEUE_SIZE)
          {
            ++dropped;
            all_queued = false;
            continue;
          }
          if (ent.enqueuedAt == util::CoDelState::TimePoint{})
            ent.enqueuedAt = util::CoDelState::Clock::now();
          queue_itr->second.push(std::move(ent));
        }
        if (is_new and queue_itr->second.empty())
        {
          pendingSessionMessageQueues.erase(queue_itr);
        }
        else
        {
          shouldCreateSession = is_new;
        }
      }
      if (dropped > 0)
      {
        m_queueStats.dropped += dropped;
        m_queueStats.tailDropped += dropped;
      }

      if (shouldCreateSession)
      {
        ownActor.dispatch([this, remote] { return QueueSessionCreation(remote); });
      }
      return all_queued;
    };

    enum class LookupOutcome
    {
      Stopped,
      Done,
      NeedLookup,
    };
    bool result = false;
    const auto outcome = co_await ownActor.invoke(
        [this, &entries, &all_queued, &remote, &link, &is_client, &result, &finish]()
            -> LookupOutcome {
          const size_t origCount = entries.size();
          std::erase_if(entries, [this](const MessageQueueEntry& ent) {
            return recentlyRemovedPaths.Contains(ent.pathid);
          });
          if (entries.empty())
            return LookupOutcome::Done;
          all_queued = (entries.size() == origCount);

          if (auto itr = m_SessionCache.find(remote); itr != m_SessionCache.end())
          {
            link = itr->second.link;
            is_client = itr->second.is_client;
            result = finish();
            return LookupOutcome::Done;
          }
          return LookupOutcome::NeedLookup;
        });
    if (outcome != LookupOutcome::NeedLookup)
      co_return result;

    const auto lookup = co_await _router->linkManager().LookupSession(remote);
    co_return co_await ownActor.invoke(
        [this, &link, &lookup, &is_client, &remote, &finish]() -> bool {
          link = lookup.link;
          is_client = lookup.is_client;
          if (link)
          {
            m_SessionRefreshRetryAt.erase(remote);
            m_SessionCache[remote] =
                CachedSession{.link = link, .is_client = is_client, .sessions = lookup.sessions};
          }
          return finish();
        });
  }

  runtime::Task<SendStatus>
  OutboundMessageHandler::QueueEncodedMessage(MessageQueueEntry ent)
  {
    auto& ownActor = actor();
    const auto remote = ent.router;
    LinkLayer_ptr link;
    std::optional<bool> is_client;

    enum class CacheCheck
    {
      NoLink,
      Hit,
      Miss,
    };
    CacheCheck cacheCheck = CacheCheck::NoLink;
    try
    {
      cacheCheck =
          co_await ownActor.invoke([this, &ownActor, &remote, &link, &is_client]() -> CacheCheck {
            if (not ownActor.running())
              return CacheCheck::NoLink;
            if (auto itr = m_SessionCache.find(remote); itr != m_SessionCache.end())
            {
              link = itr->second.link;
              is_client = itr->second.is_client;
              return CacheCheck::Hit;
            }
            return CacheCheck::Miss;
          });
    }
    catch (const runtime::ActorNotRunning&)
    {
      co_return SendStatus::NoLink;
    }
    if (cacheCheck == CacheCheck::NoLink)
      co_return SendStatus::NoLink;

    if (cacheCheck == CacheCheck::Miss)
    {
      const auto lookup = co_await _router->linkManager().LookupSession(remote);
      bool updated = false;
      try
      {
        updated = co_await ownActor.invoke(
            [this, &ownActor, &link, &lookup, &is_client, &remote]() -> bool {
              if (not ownActor.running())
                return false;
              link = lookup.link;
              is_client = lookup.is_client;
              if (link)
              {
                m_SessionRefreshRetryAt.erase(remote);
                m_SessionCache[remote] = CachedSession{
                    .link = link, .is_client = is_client, .sessions = lookup.sessions};
              }
              return true;
            });
      }
      catch (const runtime::ActorNotRunning&)
      {
        co_return SendStatus::NoLink;
      }
      if (not updated)
        co_return SendStatus::NoLink;
    }
    // if the destination is invalid, return failure on the router event loop
    if (not is_client.value_or(false) and not _router->rcLookupHandler().SessionIsAllowed(remote))
    {
      if (auto loop = _router->loop())
        co_await loop->schedule();
      co_return SendStatus::InvalidRouter;
    }

    if (recentlyRemovedPaths.Contains(ent.pathid))
    {
      if (auto loop = _router->loop())
        co_await loop->schedule();
      co_return SendStatus::NoLink;
    }

    const bool has_session = link != nullptr;
    ent.link = std::move(link);

    struct EnqueueAwaiter
    {
      OutboundMessageHandler& self;
      MessageQueueEntry ent;
      bool has_session;
      SendResolver resolver{.status = SendStatus::Congestion};

      bool
      await_ready() const noexcept
      {
        return false;
      }

      bool
      await_suspend(std::coroutine_handle<> h)
      {
        resolver.handle = h;
        ent.resolver = &resolver;
        // if we have a session to the destination, queue the message and return
        if (has_session)
        {
          if (not self.QueueOutboundMessage(std::move(ent)))
          {
            resolver.handle = {};
            resolver.status = SendStatus::Congestion;
            return false;
          }
          return true;
        }

        // if we don't have a session to the destination, queue the message onto
        // a special pending session queue for that destination, and then create
        // that pending session if there is not already a session establish attempt
        // in progress.
        bool shouldCreateSession = false;
        bool dropped = false;
        const auto dst = ent.router;
        {
          util::Lock l{self._mutex};

          // create queue for <remote> if it doesn't exist, and get iterator
          auto [queue_itr, is_new] = self.pendingSessionMessageQueues.emplace(dst, MessageQueue());
          if (queue_itr->second.size() >= MAX_PENDING_SESSION_QUEUE_SIZE)
          {
            dropped = true;
            if (is_new)
              self.pendingSessionMessageQueues.erase(queue_itr);
          }
          else
          {
            if (ent.enqueuedAt == util::CoDelState::TimePoint{})
              ent.enqueuedAt = util::CoDelState::Clock::now();
            queue_itr->second.push(std::move(ent));
            shouldCreateSession = is_new;
          }
        }

        if (dropped)
        {
          self.m_queueStats.dropped++;
          self.m_queueStats.tailDropped++;
          resolver.handle = {};
          resolver.status = SendStatus::Congestion;
          return false;
        }

        if (shouldCreateSession)
        {
          auto& selfActor = self.actor();
          try
          {
            selfActor.dispatch([&s = self, dst] { return s.QueueSessionCreation(dst); });
          }
          catch (const runtime::ActorNotRunning&)
          {
            std::vector<MessageQueueEntry> toFail;
            {
              util::Lock l{self._mutex};
              if (auto itr = self.pendingSessionMessageQueues.find(dst);
                  itr != self.pendingSessionMessageQueues.end())
              {
                while (not itr->second.empty())
                {
                  auto entry = std::move(const_cast<MessageQueueEntry&>(itr->second.top()));
                  itr->second.pop();
                  if (entry.resolver == &resolver)
                    continue;
                  toFail.push_back(std::move(entry));
                }
                self.pendingSessionMessageQueues.erase(itr);
              }
            }
            for (auto& entry : toFail)
            {
              if (entry.resolver)
                entry.resolver->Resolve(SendStatus::NoLink);
            }
            resolver.handle = {};
            resolver.status = SendStatus::NoLink;
            return false;
          }
        }
        return true;
      }

      SendStatus
      await_resume() const noexcept
      {
        return resolver.status;
      }
    };

    co_return co_await EnqueueAwaiter{
        .self = *this,
        .ent = std::move(ent),
        .has_session = has_session,
        .resolver = {.status = SendStatus::Congestion}};
  }

  void
  OutboundMessageHandler::TriggerPump()
  {
    auto& ownActor = actor();
    if (not ownActor.running())
      return;
    m_PumpDirty.store(true, std::memory_order_seq_cst);
    if (m_PumpScheduled.exchange(true, std::memory_order_seq_cst))
      return;
    const bool called_on_actor = ownActor.on_actor();
    try
    {
      ownActor.dispatch([this, called_on_actor] { return RunScheduledPump(called_on_actor); });
    }
    catch (const runtime::ActorNotRunning&)
    {
      m_PumpScheduled.store(false, std::memory_order_seq_cst);
    }
  }

  runtime::Task<void>
  OutboundMessageHandler::RunScheduledPump(bool called_on_actor)
  {
    auto& ownActor = actor();
    if (called_on_actor)
    {
      try
      {
        if (not co_await ownActor.defer())
        {
          m_PumpScheduled.store(false, std::memory_order_seq_cst);
          co_return;
        }
      }
      catch (const runtime::ActorNotRunning&)
      {
        m_PumpScheduled.store(false, std::memory_order_seq_cst);
        co_return;
      }
    }
    while (m_PumpDirty.exchange(false, std::memory_order_seq_cst))
    {
      PumpImpl();
      if (not ownActor.running())
        break;
    }
    m_PumpScheduled.store(false, std::memory_order_seq_cst);
    if (m_PumpDirty.load(std::memory_order_seq_cst) and ownActor.running()
        and not m_PumpScheduled.exchange(true, std::memory_order_seq_cst))
    {
      try
      {
        ownActor.dispatch([this] { return RunScheduledPump(true); });
      }
      catch (const runtime::ActorNotRunning&)
      {
        m_PumpScheduled.store(false, std::memory_order_seq_cst);
      }
    }
  }

  runtime::Task<void>
  OutboundMessageHandler::RefreshSessionCache(RouterID remote)
  {
    const auto lookup = co_await _router->linkManager().LookupSession(remote);
    auto& ownActor = actor();
    co_await ownActor.invoke([this, &remote, &lookup] {
      m_RefreshingSessions.erase(remote);
      if (lookup.link)
      {
        m_SessionRefreshRetryAt.erase(remote);
        m_SessionCache[remote] = CachedSession{
            .link = lookup.link, .is_client = lookup.is_client, .sessions = lookup.sessions};
        TriggerPump();
      }
      else
      {
        m_SessionCache.erase(remote);
        // Back off instead of unconditionally re-triggering Pump() so a vanished session cannot
        // spin RefreshSessionCache -> TriggerPump -> SendRoundRobin while queued packets await
        // RemovePath() or session re-establishment.
        m_SessionRefreshRetryAt[remote] = util::CoDelState::Clock::now() + 100ms;
      }
    });
  }

  runtime::Task<void>
  OutboundMessageHandler::Pump()
  {
    auto& ownActor = actor();
    if (ownActor.running() and ownActor.on_actor())
    {
      PumpImpl();
      return runtime::make_ready_task();
    }
    return PumpAsync();
  }

  runtime::Task<void>
  OutboundMessageHandler::PumpAsync()
  {
    auto& ownActor = actor();
    co_await ownActor.invoke([this] { PumpImpl(); });
  }

  void
  OutboundMessageHandler::PumpImpl()
  {
    m_Killer.TryAccess([this]() {
      recentlyRemovedPaths.Decay();
      ProcessOutboundQueue();
      // TODO: this probably shouldn't be pumping, as it defeats the purpose
      // of having a limit on sends per tick, but chaning it is potentially bad
      // and requires testing so it should be changed later.
      if (/*bool more = */ SendRoundRobin())
        TriggerPump();
      const auto now = util::CoDelState::Clock::now();
      const auto stats = m_queueStats.Snapshot();
      if (m_StatsLog.MaybeUpdate(stats, now))
      {
        log::info(
            logcat,
            "[OMH_STATS] sent={} dropped={} tail={} codel_drop={} ecn_trig={} ecn_emit={} "
            "ecn_supp={} bp_stalls={} small_prot={}",
            stats.sent,
            stats.dropped,
            stats.tailDropped,
            stats.codelDropped,
            stats.codelEcnMarked,
            stats.codelEcnEmitted,
            stats.codelEcnSuppressed,
            stats.backpressureStalls,
            stats.smallPacketProtected);
      }
    });
  }

  runtime::Task<void>
  OutboundMessageHandler::RemovePath(PathID_t pathid)
  {
    auto& ownActor = actor();
    co_await ownActor.invoke([this, pathid] {
      m_Killer.TryAccess([this, pathid]() {
        /* add the path id to a list of recently removed paths to act as a filter
         * for messages that are queued but haven't been sorted into path queues yet.
         *
         * otherwise these messages would re-create the path queue we just removed, and
         * those path queues would be leaked / never removed.
         */
        recentlyRemovedPaths.Insert(pathid);
        for (auto itr = m_PathQueues.begin(); itr != m_PathQueues.end();)
        {
          if (itr->first.pathid == pathid)
          {
            if (itr->second.inRoundRobin)
              removedSomePaths = true;
            while (not itr->second.queue.empty())
            {
              auto entry = itr->second.queue.pop_move();
              if (entry.resolver)
                entry.resolver->Resolve(SendStatus::NoLink);
            }
            itr = m_PathQueues.erase(itr);
          }
          else
          {
            ++itr;
          }
        }
      });
    });
  }

  void
  OutboundMessageHandler::Init(AbstractRouter* router, runtime::Actor* shared_actor)
  {
    _router = router;
    m_ActorPtr = shared_actor ? shared_actor : &m_Actor;
  }

  void
  OutboundMessageHandler::InvalidateSessionCache(const RouterID& remote)
  {
    auto& ownActor = actor();
    auto erase = [this, remote] {
      m_SessionCache.erase(remote);
      m_SessionRefreshRetryAt.erase(remote);
      if (auto itr = m_PeerDispatchState.find(remote); itr != m_PeerDispatchState.end()
          and itr->second->pending.load(std::memory_order_acquire) == 0)
        m_PeerDispatchState.erase(itr);
    };
    try
    {
      ownActor.dispatch(std::move(erase));
    }
    catch (const runtime::ActorNotRunning&)
    {
      return;
    }
  }

  void
  OutboundMessageHandler::startActor()
  {
    if (m_ActorPtr == &m_Actor)
      m_Actor.start("llarp-omh");
  }

  void
  OutboundMessageHandler::ClearActorState()
  {
    m_SessionCache.clear();
    m_RefreshingSessions.clear();
    m_SessionRefreshRetryAt.clear();
    m_PeerDispatchState.clear();
    m_TickScratch.clear();
    roundRobinOrder.clear();
    while (auto maybe = outboundQueue.tryPopFront())
    {
      if (maybe->resolver)
        maybe->resolver->Resolve(SendStatus::NoLink);
    }
    while (not m_RoutingQueue.empty())
    {
      auto entry = m_RoutingQueue.pop_move();
      if (entry.resolver)
      {
        if (_router)
          entry.resolver->Resolve(_router->logicActor(), SendStatus::NoLink);
        else
          entry.resolver->Resolve(SendStatus::NoLink);
      }
    }
    for (auto& [qkey, state] : m_PathQueues)
    {
      while (not state.queue.empty())
      {
        auto entry = state.queue.pop_move();
        if (entry.resolver)
          entry.resolver->Resolve(SendStatus::NoLink);
      }
    }
    m_PathQueues.clear();
    {
      util::Lock l{_mutex};
      for (auto& [remote, mq] : pendingSessionMessageQueues)
      {
        while (not mq.empty())
        {
          auto entry = std::move(const_cast<MessageQueueEntry&>(mq.top()));
          mq.pop();
          if (entry.resolver)
            entry.resolver->Resolve(SendStatus::NoLink);
        }
      }
      pendingSessionMessageQueues.clear();
    }
  }

  void
  OutboundMessageHandler::stopActor()
  {
    if (m_ActorPtr == &m_Actor)
    {
      m_Actor.stop();
      ClearActorState();
      return;
    }
    if (m_ActorPtr->on_actor() or not m_ActorPtr->running())
    {
      ClearActorState();
      return;
    }
    auto ftr = std::make_shared<runtime::CompletionFuture>();
    try
    {
      m_ActorPtr->dispatch([this, prom = runtime::CompletionPromise{ftr}]() mutable {
        ClearActorState();
        prom.finish(true);
      });
    }
    catch (const runtime::ActorNotRunning&)
    {
      ClearActorState();
      return;
    }
    if (not ftr->wait())
      ClearActorState();
  }

  static inline SendStatus
  ToSendStatus(const SessionResult result)
  {
    switch (result)
    {
      case SessionResult::Establish:
        return SendStatus::Success;
      case SessionResult::Timeout:
      case SessionResult::EstablishFail:
        return SendStatus::Timeout;
      case SessionResult::RouterNotFound:
        return SendStatus::RouterNotFound;
      case SessionResult::InvalidRouter:
        return SendStatus::InvalidRouter;
      case SessionResult::NoLink:
        return SendStatus::NoLink;
    }
    throw std::invalid_argument{
        fmt::format("SessionResult {} has no corresponding SendStatus when transforming", result)};
  }

  runtime::Task<void>
  OutboundMessageHandler::QueueSessionCreation(RouterID remote)
  {
    const auto result = co_await _router->linkManager().GetSessionMaker()->CreateSessionTo(remote);
    auto& ownActor = actor();
    co_await ownActor.invoke(
        [this, remote, result] { FinalizeSessionRequest(remote, ToSendStatus(result)); });
  }

  bool
  OutboundMessageHandler::EncodeBuffer(const ILinkMessage& msg, std::span<byte_t>& buf)
  {
    try
    {
      serialize::Encode(buf, msg);
      return true;
    }
    catch (const std::exception& e)
    {
      log::warning(logcat, "failed to encode outbound message: {}", e.what());
      return false;
    }
  }

  bool
  OutboundMessageHandler::EncodeEntry(
      MessageQueueEntry& entry, const ILinkMessage& msg, std::span<byte_t> scratch)
  {
    auto buf = scratch;
    if (not EncodeBuffer(msg, buf))
      return false;
    auto written = llarp::span_consumed(scratch, buf);
    entry.encodedSize = static_cast<uint32_t>(written.size());
    if (IsTunnelECNVersion(msg.version))
    {
      if (const auto* up = dynamic_cast<const RelayUpstreamMessage*>(&msg))
      {
        entry.relayECNMsg = std::make_unique<RelayUpstreamMessage>(*up);
        return true;
      }
      if (const auto* down = dynamic_cast<const RelayDownstreamMessage*>(&msg))
      {
        entry.relayECNMsg = std::make_unique<RelayDownstreamMessage>(*down);
        return true;
      }
    }
    entry.message.assign(written.begin(), written.end());
    return true;
  }

  bool
  OutboundMessageHandler::FinalizeEntry(MessageQueueEntry& entry)
  {
    if (not entry.relayECNMsg)
      return true;
    std::array<byte_t, MAX_LINK_MSG_SIZE> linkmsg_buffer;
    auto buf_storage = std::span<byte_t>{linkmsg_buffer};
    auto buf = buf_storage;
    const bool ok = EncodeBuffer(*entry.relayECNMsg, buf);
    entry.relayECNMsg.reset();
    if (not ok)
      return false;
    auto written = llarp::span_consumed(buf_storage, buf);
    entry.message.assign(written.begin(), written.end());
    entry.encodedSize = static_cast<uint32_t>(entry.message.size());
    return true;
  }

  runtime::Task<void>
  OutboundMessageHandler::Send(MessageQueueEntry ent)
  {
    auto resolveResolver = [this](SendResolver* resolver, SendStatus status) {
      if (not resolver)
        return;
      if (_router)
        resolver->Resolve(_router->logicActor(), status);
      else
        resolver->Resolve(status);
    };

    if (not FinalizeEntry(ent))
    {
      resolveResolver(ent.resolver, SendStatus::Congestion);
      co_return;
    }
    m_queueStats.sent++;
    auto* resolver = ent.resolver;
    const auto status =
        co_await SendAsync(ent.router, std::move(ent.link), std::move(ent.message), ent.priority);
    resolveResolver(resolver, status);
  }

  runtime::Task<void>
  OutboundMessageHandler::SendBatchNoWait(
      RouterID remote,
      LinkLayer_ptr link,
      std::vector<ILinkLayer::OutboundMessageItem> batch,
      size_t reserved,
      std::shared_ptr<PeerDispatchState> dispatchState)
  {
    bool invalidateCache = false;
    try
    {
      if (not batch.empty())
      {
        if (link)
        {
          batch = co_await link->SendBatchNoWait(remote, std::move(batch));
          if (not batch.empty())
          {
            InvalidateSessionCache(remote);
            co_await _router->linkManager().SendBatchNoWait(remote, std::move(batch));
          }
        }
        else
        {
          co_await _router->linkManager().SendBatchNoWait(remote, std::move(batch));
        }
      }
    }
    catch (const std::exception& ex)
    {
      log::warning(
          logcat, "failed to dispatch batch to {}: {}; releasing reservation", remote, ex.what());
      invalidateCache = static_cast<bool>(link);
    }
    if (reserved > 0 and dispatchState)
    {
      dispatchState->pending.fetch_sub(reserved, std::memory_order_seq_cst);
      if (dispatchState->deferred.exchange(false, std::memory_order_seq_cst))
        TriggerPump();
    }
    if (invalidateCache)
      InvalidateSessionCache(remote);
  }

  runtime::Task<SendStatus>
  OutboundMessageHandler::SendAsync(
      RouterID router, LinkLayer_ptr link, ILinkSession::Message_t message, uint16_t priority)
  {
    ILinkSession::DeliveryStatus status = ILinkSession::DeliveryStatus::eDeliveryDropped;
    if (link)
    {
      status = co_await link->SendTo(router, std::move(message), priority);
    }
    else
    {
      status = co_await _router->linkManager().SendTo(router, std::move(message), priority);
    }
    if (status == ILinkSession::DeliveryStatus::eDeliverySuccess)
      co_return SendStatus::Success;
    if (status == ILinkSession::DeliveryStatus::eDeliveryTimeout)
      co_return SendStatus::Timeout;
    co_return SendStatus::Congestion;
  }

  bool
  OutboundMessageHandler::QueueOutboundMessage(MessageQueueEntry entry)
  {
    if (outboundQueue.tryPushBack(std::move(entry)) != llarp::thread::QueueReturn::Success)
    {
      m_queueStats.dropped++;
      m_queueStats.tailDropped++;
      return false;
    }
    else
    {
      m_queueStats.queued++;
      uint32_t queueSize = outboundQueue.size();
      m_queueStats.queueWatermark.store(
          std::max(queueSize, m_queueStats.queueWatermark.load(std::memory_order_relaxed)),
          std::memory_order_relaxed);
      TriggerPump();
    }

    return true;
  }

  bool
  OutboundMessageHandler::EnqueueIntoPathQueue(MessageQueueEntry entry)
  {
    // messages may still be queued for processing when a pathid is removed,
    // so check here if the pathid was recently removed.
    if (recentlyRemovedPaths.Contains(entry.pathid))
    {
      if (entry.resolver)
      {
        if (_router)
          entry.resolver->Resolve(_router->logicActor(), SendStatus::NoLink);
        else
          entry.resolver->Resolve(SendStatus::NoLink);
      }
      return false;
    }

    if (entry.pathid.IsZero())
    {
      if (entry.enqueuedAt == util::CoDelState::TimePoint{})
        entry.enqueuedAt = util::CoDelState::Clock::now();
      m_RoutingQueue.push(std::move(entry));
      return true;
    }

    const QueueKey key{.pathid = entry.pathid, .flowKey = entry.flowKey};
    auto& state = m_PathQueues[key];

    if (state.queue.size() < MAX_PATH_QUEUE_SIZE)
    {
      if (entry.enqueuedAt == util::CoDelState::TimePoint{})
        entry.enqueuedAt = util::CoDelState::Clock::now();
      state.queue.push(std::move(entry));
      if (not state.inRoundRobin)
      {
        state.inRoundRobin = true;
        roundRobinOrder.push_back(key);
      }
      return true;
    }

    if (entry.resolver)
    {
      if (_router)
        entry.resolver->Resolve(_router->logicActor(), SendStatus::Congestion);
      else
        entry.resolver->Resolve(SendStatus::Congestion);
    }
    m_queueStats.dropped++;
    m_queueStats.tailDropped++;
    return false;
  }

  void
  OutboundMessageHandler::ProcessOutboundQueue()
  {
    while (auto maybe = outboundQueue.tryPopFront())
    {
      EnqueueIntoPathQueue(std::move(*maybe));
    }
  }

  void
  OutboundMessageHandler::DecayPathLoad(
      PathLoadState& state, util::CoDelState::TimePoint now) noexcept
  {
    static constexpr double LoadDecayTauMs = 50.0;
    if (state.bytes > 0.0 and state.lastUpdate != util::CoDelState::TimePoint{}
        and now > state.lastUpdate)
    {
      const double dtMs = std::chrono::duration<double, std::milli>(now - state.lastUpdate).count();
      state.bytes *= std::exp(-dtMs / LoadDecayTauMs);
      if (state.bytes < 1.0)
        state.bytes = 0.0;
    }
    state.lastUpdate = now;
  }

  bool
  OutboundMessageHandler::SendRoundRobin()
  {
    m_queueStats.numTicks++;
    auto& ownActor = actor();

    auto& scratch = m_TickScratch;
    scratch.clear();

    struct ScratchCleanupGuard
    {
      TickScratch& scratch;
      ~ScratchCleanupGuard() noexcept
      {
        scratch.liveSessions.clear();
        scratch.noWaitBatches.clear();
      }
    } scratchGuard{.scratch = scratch};

    auto dispatchEntry = [&](MessageQueueEntry entry) {
      if (entry.resolver)
      {
        ownActor.dispatch(
            [this, ent = std::move(entry)]() mutable { return Send(std::move(ent)); });
        return;
      }
      if (not FinalizeEntry(entry))
        return;
      m_queueStats.sent++;
      auto& batch = scratch.noWaitBatches[entry.router];
      if (not batch.link and entry.link)
        batch.link = std::move(entry.link);
      batch.items.emplace_back(
          ILinkLayer::OutboundMessageItem{
              .message = std::move(entry.message), .priority = entry.priority});
    };

    // send routing messages first priority
    while (not m_RoutingQueue.empty())
    {
      dispatchEntry(m_RoutingQueue.pop_move());
    }

    // if any paths have been removed since last tick, remove any stale
    // entries from the round-robin ordering
    if (removedSomePaths)
    {
      std::erase_if(roundRobinOrder, [this](const QueueKey& qkey) {
        return not m_PathQueues.contains(qkey);
      });
      removedSomePaths = false;
    }

    bool has_more = false;
    if (not roundRobinOrder.empty())
    {
      const auto now = util::CoDelState::Clock::now();

      for (const auto& qkey : roundRobinOrder)
      {
        auto itr = m_PathQueues.find(qkey);
        if (itr == m_PathQueues.end() or itr->second.queue.empty())
          continue;
        auto& state = itr->second;
        const auto& dst = state.queue.top().router;
        DecayPathLoad(state.load, now);
        state.load.peer = dst;
        scratch.activePathPeer.emplace(qkey, dst);
        scratch.peerActiveCount[dst]++;
        scratch.peerActiveLoad[dst] += state.load.bytes;
      }

      auto batchedForPeer = [&](const RouterID& remote) -> size_t {
        if (auto batch_itr = scratch.noWaitBatches.find(remote);
            batch_itr != scratch.noWaitBatches.end())
          return batch_itr->second.items.size();
        return 0;
      };

      auto pendingDispatchedForPeer = [&](const RouterID& remote) -> size_t {
        if (auto itr = m_PeerDispatchState.find(remote); itr != m_PeerDispatchState.end())
          return itr->second->pending.load(std::memory_order_seq_cst);
        return 0;
      };

      auto getLiveSessions =
          [&](const RouterID& remote) -> const std::vector<std::shared_ptr<ILinkSession>>& {
        auto [itr, inserted] = scratch.liveSessions.try_emplace(remote);
        if (inserted)
        {
          if (auto cache_itr = m_SessionCache.find(remote); cache_itr != m_SessionCache.end())
          {
            itr->second.reserve(cache_itr->second.sessions.size());
            for (const auto& weak : cache_itr->second.sessions)
            {
              if (auto sess = weak.lock())
                itr->second.emplace_back(std::move(sess));
            }
          }
        }
        return itr->second;
      };

      auto peerHasCapacity = [&](const RouterID& remote, size_t limit) -> bool {
        if (auto blk = scratch.peerBlockedLimit.find(remote);
            blk != scratch.peerBlockedLimit.end() and limit <= blk->second)
          return false;

        auto inflight_itr = scratch.peerInflight.find(remote);
        if (inflight_itr != scratch.peerInflight.end() and inflight_itr->second < limit)
          return true;

        const auto& liveSessions = getLiveSessions(remote);
        if (liveSessions.empty())
        {
          // Session cache entry is missing or all cached weak_ptrs expired, so we cannot observe
          // backlog or arm a drain notification on any session. Refresh the cache asynchronously
          // (with backoff if a prior lookup found no session) instead of treating backlog as 0.
          m_SessionCache.erase(remote);
          const auto retryItr = m_SessionRefreshRetryAt.find(remote);
          const bool backoffActive =
              (retryItr != m_SessionRefreshRetryAt.end() and now < retryItr->second);
          if (not backoffActive and m_RefreshingSessions.insert(remote).second)
          {
            ownActor.dispatch([this, remote] { return RefreshSessionCache(remote); });
          }
          if (scratch.stalledPeers.insert(remote).second)
            m_queueStats.backpressureStalls++;
          scratch.peerBlockedLimit[remote] = std::numeric_limits<size_t>::max();
          return false;
        }
        if (inflight_itr == scratch.peerInflight.end())
        {
          size_t initial = batchedForPeer(remote) + pendingDispatchedForPeer(remote);
          for (const auto& sess : liveSessions)
            initial += sess->SendQueueBacklog();
          inflight_itr = scratch.peerInflight.emplace(remote, initial).first;
          if (inflight_itr->second < limit)
            return true;
        }

        // Dekker handshake across all live sessions and in-flight SendBatchNoWait dispatches for
        // this peer: mark backpressured / deferred then re-check aggregate atomic backlog so a
        // drain wakeup cannot be lost between our check and returning from SendRoundRobin().
        for (const auto& sess : liveSessions)
          sess->MarkBackpressured();
        const size_t batched = batchedForPeer(remote);
        std::shared_ptr<PeerDispatchState> dispatchState;
        if (auto ds_itr = m_PeerDispatchState.find(remote); ds_itr != m_PeerDispatchState.end())
          dispatchState = ds_itr->second;
        else if (batched > 0)
        {
          dispatchState = std::make_shared<PeerDispatchState>();
          m_PeerDispatchState.emplace(remote, dispatchState);
        }
        const bool hadPendingOrBatched = batched > 0
            or (dispatchState and dispatchState->pending.load(std::memory_order_seq_cst) > 0);
        if (hadPendingOrBatched and dispatchState)
          dispatchState->deferred.store(true, std::memory_order_seq_cst);

        size_t current = 0;
        for (const auto& sess : liveSessions)
          current += sess->SendQueueBacklog();
        const size_t pending =
            dispatchState ? dispatchState->pending.load(std::memory_order_seq_cst) : 0;
        inflight_itr->second = current + batched + pending;
        if (inflight_itr->second < limit)
        {
          if (not scratch.stalledPeers.contains(remote))
          {
            for (const auto& sess : liveSessions)
              sess->ClearBackpressured();
            if (dispatchState)
              dispatchState->deferred.store(false, std::memory_order_seq_cst);
          }
          return true;
        }
        if (dispatchState and pending == 0 and batched == 0
            and not scratch.stalledPeers.contains(remote))
          dispatchState->deferred.store(false, std::memory_order_seq_cst);
        if (scratch.stalledPeers.insert(remote).second)
          m_queueStats.backpressureStalls++;
        auto& blocked = scratch.peerBlockedLimit[remote];
        blocked = std::max(blocked, limit);
        return false;
      };

      // Byte-fair Deficit Round-Robin (DRR) with per-path fair-share BQL isolation and
      // collateral CoDel protection across paths sharing a peer link.
      size_t consecutive_unserviced = 0;
      static constexpr size_t MaxCoDelDropsPerTurn = 1;
      for (size_t sent_count = 0;
           sent_count < MAX_OUTBOUND_MESSAGES_PER_TICK and not roundRobinOrder.empty();)
      {
        QueueKey qkey = std::move(roundRobinOrder.front());
        roundRobinOrder.pop_front();

        auto state_itr = m_PathQueues.find(qkey);
        if (state_itr == m_PathQueues.end())
          continue;
        auto& state = state_itr->second;
        auto& message_queue = state.queue;
        bool made_progress = false;
        if (not message_queue.empty())
        {
          auto& codel = state.codel;
          auto& deficit = state.deficit;
          bool quantumGranted = false;
          size_t drops = 0;
          size_t sentInTurn = 0;

          while (not message_queue.empty() and sent_count < MAX_OUTBOUND_MESSAGES_PER_TICK)
          {
            const auto& front = message_queue.top();
            const auto dst = front.router;
            const size_t frontSize =
                std::max<size_t>(1, front.encodedSize ? front.encodedSize : front.message.size());
            const bool isHighPriority = (front.priority > 0 or front.resolver != nullptr);

            const auto activeCountItr = scratch.peerActiveCount.find(dst);
            const size_t activeOnPeer = activeCountItr != scratch.peerActiveCount.end()
                ? activeCountItr->second
                : size_t{1};
            const auto activeLoadItr = scratch.peerActiveLoad.find(dst);
            const double peerLoad =
                activeLoadItr != scratch.peerActiveLoad.end() ? activeLoadItr->second : 0.0;
            const double pathLoad = state.load.bytes;
            const bool hasContention =
                (activeOnPeer > 1) and (peerLoad >= static_cast<double>(DRR_QUANTUM_BYTES));
            const double fairShare =
                hasContention ? (peerLoad / static_cast<double>(activeOnPeer)) : 0.0;
            const bool underShare = hasContention and (pathLoad < fairShare * 0.85);
            const bool overShare = hasContention and (pathLoad > fairShare * 1.15);

            size_t bqlLimit = MAX_LINK_INFLIGHT_MESSAGES;
            if (front.priority == RELAY_ACK_PRIORITY)
            {
              bqlLimit = MAX_LINK_INFLIGHT_MESSAGES + MAX_LINK_INFLIGHT_ACK_HEADROOM;
            }
            else if (
                underShare
                and (not scratch.underShareBurstUsed.contains(qkey) or scratch.underShareBurstUsed[qkey] < MIN_PATH_BQL_RESERVE))
            {
              bqlLimit = MAX_LINK_INFLIGHT_MESSAGES + MAX_LINK_INFLIGHT_UNDERSHARE_HEADROOM;
            }
            else if (overShare)
            {
              bqlLimit = MAX_LINK_INFLIGHT_OVERSHARE;
            }

            const bool subject_to_bql =
                (front.priority <= RELAY_ACK_PRIORITY and front.resolver == nullptr);
            if (subject_to_bql and not peerHasCapacity(dst, bqlLimit))
              break;

            if (not quantumGranted)
            {
              deficit =
                  std::min(deficit + DRR_QUANTUM_BYTES, std::max(frontSize, DRR_QUANTUM_BYTES * 2));
              quantumGranted = true;
            }

            if (not isHighPriority and frontSize > deficit)
            {
              if (sentInTurn > 0)
                break;
            }

            auto entry = message_queue.pop_move();
            const size_t entrySize = entry.encodedSize ? entry.encodedSize : entry.message.size();
            bool localCE = false;
            const bool droppable = (entry.priority == 0 and entry.resolver == nullptr);
            if (droppable and drops < MaxCoDelDropsPerTurn
                and entry.enqueuedAt != util::CoDelState::TimePoint{})
            {
              if (underShare)
              {
                // Do not punish an under-share path whose sojourn grew while an over-share
                // sibling path held the shared peer BQL.
                codel.Reset();
              }
              else
              {
                const auto sojourn =
                    std::chrono::duration_cast<util::CoDelState::Duration>(now - entry.enqueuedAt);
                if (codel.ShouldDrop(now, sojourn, message_queue.empty()))
                {
                  if (entrySize <= SMALL_CONTROL_MESSAGE_BYTES)
                  {
                    m_queueStats.smallPacketProtected++;
                    ++drops;
                  }
                  else if (sojourn < CODEL_ECN_DROP_CEILING and entry.relayECNMsg != nullptr)
                  {
                    // 1-bit ECN CE: feed local congestion into the per-path CE mixer instead of
                    // dropping while sojourn remains below CODEL_ECN_DROP_CEILING. Count against
                    // MaxCoDelDropsPerTurn so a lagging m_DropNext cannot burst-trigger every
                    // packet in one turn and accelerate CoDel's drop rate.
                    localCE = true;
                    m_queueStats.codelEcnMarked++;
                    ++drops;
                  }
                  else
                  {
                    m_queueStats.dropped++;
                    m_queueStats.codelDropped++;
                    made_progress = true;
                    ++drops;
                    continue;
                  }
                }
              }
            }

            if (entry.relayECNMsg)
            {
              const bool incomingCE =
                  localCE or IsTunnelECNMarked(GetRelayFlags(*entry.relayECNMsg));
              byte_t newFlags = ClearTunnelECNCE();
              if (incomingCE or state.ceMixer.HasPending())
              {
                const bool eligibleToEmit =
                    (entry.priority == 0 and entrySize > SMALL_CONTROL_MESSAGE_BYTES);
                const bool emitCE = state.ceMixer.Process(
                    incomingCE, eligibleToEmit, now, []() { return randint(); });
                if (emitCE)
                  m_queueStats.codelEcnEmitted++;
                else if (incomingCE)
                  m_queueStats.codelEcnSuppressed++;
                newFlags = emitCE ? MarkTunnelECNCE() : ClearTunnelECNCE();
              }
              SetRelayFlags(*entry.relayECNMsg, newFlags);
            }
            if (not FinalizeEntry(entry))
            {
              if (entry.resolver)
              {
                if (_router)
                  entry.resolver->Resolve(_router->logicActor(), SendStatus::Congestion);
                else
                  entry.resolver->Resolve(SendStatus::Congestion);
              }
              made_progress = true;
              continue;
            }

            const size_t sentBytes = std::max<size_t>(1, entry.message.size());
            deficit = (deficit > sentBytes) ? (deficit - sentBytes) : 0;

            state.load.peer = dst;
            state.load.bytes += static_cast<double>(sentBytes);
            if (auto ap = scratch.activePathPeer.find(qkey); ap != scratch.activePathPeer.end())
              scratch.peerActiveLoad[ap->second] += static_cast<double>(sentBytes);

            const bool count_inflight = (entry.resolver == nullptr);
            const bool usedUnderShareBurst =
                (entry.priority == 0 and count_inflight and underShare);
            dispatchEntry(std::move(entry));
            if (count_inflight)
            {
              if (auto inflight_itr = scratch.peerInflight.find(dst);
                  inflight_itr != scratch.peerInflight.end())
              {
                if (usedUnderShareBurst and inflight_itr->second >= MAX_LINK_INFLIGHT_MESSAGES)
                  ++scratch.underShareBurstUsed[qkey];
                ++inflight_itr->second;
              }
            }
            made_progress = true;
            ++sentInTurn;
            ++sent_count;
          }
        }

        if (message_queue.empty())
        {
          state.deficit = 0;
          state.inRoundRobin = false;
          if (auto ap = scratch.activePathPeer.find(qkey); ap != scratch.activePathPeer.end())
          {
            const auto& activePeer = ap->second;
            if (scratch.peerActiveCount[activePeer] > 0)
              --scratch.peerActiveCount[activePeer];
            scratch.peerActiveLoad[activePeer] =
                std::max(0.0, scratch.peerActiveLoad[activePeer] - state.load.bytes);
            scratch.activePathPeer.erase(ap);
          }
          if (made_progress)
            consecutive_unserviced = 0;
        }
        else
        {
          roundRobinOrder.push_back(std::move(qkey));
          if (made_progress)
            consecutive_unserviced = 0;
          else
            consecutive_unserviced++;
        }

        // if all remaining active queues were unserviced in a row, all remaining queues are
        // backpressured.
        if (roundRobinOrder.empty() or consecutive_unserviced >= roundRobinOrder.size())
        {
          break;
        }
      }

      m_queueStats.perTickMax.store(
          std::max(
              static_cast<uint32_t>(consecutive_unserviced),
              m_queueStats.perTickMax.load(std::memory_order_relaxed)),
          std::memory_order_relaxed);
      has_more = not roundRobinOrder.empty() and consecutive_unserviced < roundRobinOrder.size();
    }

    scratch.liveSessions.clear();
    for (auto& [remote, batch] : scratch.noWaitBatches)
    {
      const size_t count = batch.items.size();
      auto& statePtr = m_PeerDispatchState[remote];
      if (not statePtr)
        statePtr = std::make_shared<PeerDispatchState>();
      statePtr->pending.fetch_add(count, std::memory_order_seq_cst);
      ownActor.dispatch([this,
                         remote,
                         count,
                         statePtr,
                         link = std::move(batch.link),
                         items = std::move(batch.items)]() mutable {
        return SendBatchNoWait(
            remote, std::move(link), std::move(items), count, std::move(statePtr));
      });
    }

    return has_more;
  }

  void
  OutboundMessageHandler::FinalizeSessionRequest(const RouterID& router, SendStatus status)
  {
    MessageQueue movedMessages;
    {
      util::Lock l(_mutex);
      auto itr = pendingSessionMessageQueues.find(router);

      if (itr == pendingSessionMessageQueues.end())
      {
        return;
      }

      movedMessages.swap(itr->second);

      pendingSessionMessageQueues.erase(itr);
    }

    auto& ownActor = actor();
    bool queued_any = false;
    while (!movedMessages.empty())
    {
      auto entry = std::move(const_cast<MessageQueueEntry&>(movedMessages.top()));
      movedMessages.pop();

      if (status == SendStatus::Success)
      {
        if (recentlyRemovedPaths.Contains(entry.pathid))
        {
          if (entry.resolver)
          {
            if (_router)
              entry.resolver->Resolve(_router->logicActor(), SendStatus::NoLink);
            else
              entry.resolver->Resolve(SendStatus::NoLink);
          }
          continue;
        }
        if (entry.resolver)
        {
          ownActor.dispatch(
              [this, ent = std::move(entry)]() mutable { return Send(std::move(ent)); });
        }
        else
        {
          if (EnqueueIntoPathQueue(std::move(entry)))
          {
            m_queueStats.queued++;
            queued_any = true;
          }
        }
      }
      else
      {
        if (entry.resolver)
        {
          if (_router)
            entry.resolver->Resolve(_router->logicActor(), status);
          else
            entry.resolver->Resolve(status);
        }
      }
    }
    if (queued_any)
    {
      m_SessionRefreshRetryAt.erase(router);
      TriggerPump();
    }
  }

  runtime::Actor&
  OutboundMessageHandler::actor()
  {
    return *m_ActorPtr;
  }

  OutboundQueueStats
  OutboundMessageHandler::GetQueueStats() const
  {
    return m_queueStats.Snapshot();
  }

  bool
  OutboundMessageHandler::MessageQueueEntry::operator>(const MessageQueueEntry& other) const
  {
    if (priority != other.priority)
      return priority < other.priority;
    return seqno > other.seqno;
  }

}  // namespace llarp
