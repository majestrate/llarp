#pragma once

#include <llarp/util/fair_queue.hpp>
#include <llarp/util/thread/queue.hpp>

#include <atomic>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <functional>
#include <map>
#include <optional>
#include <set>
#include <unordered_map>
#include <unordered_set>
#include <utility>
#include <vector>

namespace llarp::thread
{
  /// Lock-free producer -> actor-thread ordered completion queue.
  ///
  /// Producers complete work out of order on worker threads and submit results with
  /// monotonically allocated tickets via Complete(). A single coalesced flush on the
  /// owning actor thread drains completions via Drain() and invokes the caller's
  /// delivery callback in ticket order. If a gap exceeds MaxReorderWindow entries,
  /// the missing ticket is skipped so a dropped completion can never stall delivery.
  template <typename T, size_t QueueCapacity = 4096, size_t MaxReorderWindow = 512>
  class OrderedCompletionQueue
  {
    static_assert(QueueCapacity > 0, "QueueCapacity must be positive");
    static_assert(MaxReorderWindow > 0, "MaxReorderWindow must be positive");

   public:
    using Clock = std::chrono::steady_clock;
    using TimePoint = Clock::time_point;
    static constexpr auto MaxReorderDelay = std::chrono::milliseconds{250};

   private:
    struct Entry
    {
      uint64_t ticket{0};
      T value;
    };

    uint64_t m_NextTicket{0};
    uint64_t m_NextDeliverTicket{0};
    std::map<uint64_t, T> m_Pending;
    std::set<uint64_t> m_DroppedTickets;
    TimePoint m_GapSince{};
    Queue<Entry> m_Completed{QueueCapacity};
    Queue<uint64_t> m_Dropped{QueueCapacity};
    std::atomic<bool> m_FlushScheduled{false};

    void
    AdvancePastDropped()
    {
      while (not m_DroppedTickets.empty() and *m_DroppedTickets.begin() <= m_NextDeliverTicket)
      {
        if (*m_DroppedTickets.begin() == m_NextDeliverTicket)
          ++m_NextDeliverTicket;
        m_DroppedTickets.erase(m_DroppedTickets.begin());
      }
    }

    std::optional<uint64_t>
    EarliestBufferedTicket() const
    {
      std::optional<uint64_t> earliest;
      if (not m_Pending.empty())
        earliest = m_Pending.begin()->first;
      if (not m_DroppedTickets.empty())
      {
        const auto dropped = *m_DroppedTickets.begin();
        if (not earliest or dropped < *earliest)
          earliest = dropped;
      }
      return earliest;
    }

    void
    SkipStalledWindowIfNeeded(TimePoint now)
    {
      while (true)
      {
        AdvancePastDropped();
        const auto earliest = EarliestBufferedTicket();
        if (not earliest or *earliest <= m_NextDeliverTicket)
        {
          m_GapSince = {};
          return;
        }
        if (m_GapSince == TimePoint{})
          m_GapSince = now;
        const size_t bufferedCount = m_Pending.size() + m_DroppedTickets.size();
        if (bufferedCount >= MaxReorderWindow or (now - m_GapSince) >= MaxReorderDelay)
        {
          m_NextDeliverTicket = *earliest;
          m_GapSince = {};
          AdvancePastDropped();
          continue;
        }
        return;
      }
    }

    template <typename DeliverFn>
    void
    DrainContiguous(DeliverFn&& deliver, TimePoint now)
    {
      while (true)
      {
        SkipStalledWindowIfNeeded(now);
        if (m_Pending.empty() or m_Pending.begin()->first > m_NextDeliverTicket)
          break;
        auto node = m_Pending.extract(m_Pending.begin());
        if (node.key() == m_NextDeliverTicket)
          ++m_NextDeliverTicket;
        deliver(std::move(node.mapped()));
      }
    }

   public:
    OrderedCompletionQueue() = default;
    OrderedCompletionQueue(const OrderedCompletionQueue&) = delete;
    OrderedCompletionQueue&
    operator=(const OrderedCompletionQueue&) = delete;

    /// Allocate the next monotonic ticket (must be called on the owning actor thread).
    uint64_t
    AllocateTicket()
    {
      return m_NextTicket++;
    }

    /// Submit a completed value from any worker thread and invoke scheduleFlush()
    /// at most once while a flush is already scheduled or running.
    template <typename ScheduleFn>
    void
    Complete(uint64_t ticket, T value, ScheduleFn&& scheduleFlush)
    {
      if (m_Completed.tryPushBack(Entry{.ticket = ticket, .value = std::move(value)})
          != QueueReturn::Success)
      {
        // Record the dropped ticket so Drain() can skip the missing sequence number immediately
        // instead of stalling subsequent completions.
        (void)m_Dropped.tryPushBack(ticket);
      }
      if (not m_FlushScheduled.exchange(true, std::memory_order_seq_cst))
        scheduleFlush();
    }

    /// Drain all currently completed items and deliver them in ticket order.
    /// Must be called on the owning actor thread from the scheduled flush callback.
    /// Returns the deadline by which any remaining reorder gap will be skipped, or
    /// std::nullopt if no gap is waiting, so callers can schedule an actor-thread retry.
    template <typename DeliverFn>
    std::optional<TimePoint>
    Drain(DeliverFn&& deliver, TimePoint now = Clock::now())
    {
      while (true)
      {
        while (auto dropped = m_Dropped.tryPopFront())
        {
          if (*dropped >= m_NextDeliverTicket)
            m_DroppedTickets.insert(*dropped);
        }
        while (auto maybe = m_Completed.tryPopFront())
        {
          if (maybe->ticket >= m_NextDeliverTicket)
            m_Pending.emplace(maybe->ticket, std::move(maybe->value));
        }
        DrainContiguous(deliver, now);
        m_FlushScheduled.store(false, std::memory_order_seq_cst);
        if (m_Completed.empty() and m_Dropped.empty())
          return NextGapDeadline();
        if (m_FlushScheduled.exchange(true, std::memory_order_seq_cst))
          return NextGapDeadline();
      }
    }

    /// Returns the deadline by which a currently stalled reorder gap will be skipped,
    /// or std::nullopt if no gap is waiting (owning actor thread only).
    std::optional<TimePoint>
    NextGapDeadline() const
    {
      const auto earliest = EarliestBufferedTicket();
      if (not earliest or *earliest <= m_NextDeliverTicket or m_GapSince == TimePoint{})
        return std::nullopt;
      return m_GapSince + MaxReorderDelay;
    }

    /// Returns true if a pending reorder gap has reached MaxReorderDelay (owning actor only).
    bool
    HasStalledGap(TimePoint now = Clock::now()) const
    {
      const auto deadline = NextGapDeadline();
      return deadline.has_value() and now >= *deadline;
    }

    /// Release the scheduled-flush flag if dispatching onto the owning actor was skipped
    /// (for example, because the actor is no longer running).
    void
    CancelScheduledFlush()
    {
      m_FlushScheduled.store(false, std::memory_order_seq_cst);
    }
  };

  /// Per-incarnation ticket issued by KeyedOrderedCompletionQueue.
  /// Pairing a monotonically increasing flow generation with a per-flow sequence number
  /// guarantees that completions from an erased or pruned flow can never collide with a
  /// later incarnation that reuses the same key.
  struct KeyedTicket
  {
    uint64_t generation{0};
    uint64_t seq{0};

    constexpr bool
    operator==(const KeyedTicket&) const = default;
  };

  /// Lock-free producer -> actor-thread keyed ordered completion queue.
  ///
  /// Each key maintains its own independent monotonic ticket sequence and reorder window,
  /// eliminating cross-flow head-of-line blocking when multiple conversations share a
  /// single worker pool and owning actor. Completions from all flows still funnel through
  /// one lock-free ring buffer with a single coalesced flush trigger, and ready items across
  /// flows are delivered in rotating round-robin order while preserving strict ticket order
  /// within each flow.
  template <typename Key, typename T, size_t QueueCapacity = 4096, size_t MaxReorderWindow = 512>
  class KeyedOrderedCompletionQueue
  {
    static_assert(QueueCapacity > 0, "QueueCapacity must be positive");
    static_assert(MaxReorderWindow > 0, "MaxReorderWindow must be positive");

   public:
    using Ticket = KeyedTicket;
    using Clock = std::chrono::steady_clock;
    using TimePoint = Clock::time_point;
    static constexpr auto MaxReorderDelay = std::chrono::milliseconds{250};

   private:
    struct Entry
    {
      Key key{};
      Ticket ticket{};
      T value;
    };

    struct DroppedEntry
    {
      Key key{};
      Ticket ticket{};
    };

    struct FlowState
    {
      uint64_t generation{0};
      uint64_t nextTicket{0};
      uint64_t nextDeliverTicket{0};
      std::map<uint64_t, T> pending;
      std::set<uint64_t> dropped;
      TimePoint gapSince{};
    };

    static void
    AdvancePastDropped(FlowState& flow)
    {
      while (not flow.dropped.empty() and *flow.dropped.begin() <= flow.nextDeliverTicket)
      {
        if (*flow.dropped.begin() == flow.nextDeliverTicket)
          ++flow.nextDeliverTicket;
        flow.dropped.erase(flow.dropped.begin());
      }
    }

    static std::optional<uint64_t>
    EarliestBufferedTicket(const FlowState& flow)
    {
      std::optional<uint64_t> earliest;
      if (not flow.pending.empty())
        earliest = flow.pending.begin()->first;
      if (not flow.dropped.empty())
      {
        const auto dropped = *flow.dropped.begin();
        if (not earliest or dropped < *earliest)
          earliest = dropped;
      }
      return earliest;
    }

    static void
    SkipStalledWindowIfNeeded(FlowState& flow, TimePoint now)
    {
      while (true)
      {
        AdvancePastDropped(flow);
        const auto earliest = EarliestBufferedTicket(flow);
        if (not earliest or *earliest <= flow.nextDeliverTicket)
        {
          flow.gapSince = {};
          return;
        }
        if (flow.gapSince == TimePoint{})
          flow.gapSince = now;
        const size_t bufferedCount = flow.pending.size() + flow.dropped.size();
        if (bufferedCount >= MaxReorderWindow or (now - flow.gapSince) >= MaxReorderDelay)
        {
          flow.nextDeliverTicket = *earliest;
          flow.gapSince = {};
          AdvancePastDropped(flow);
          continue;
        }
        return;
      }
    }

    static bool
    IsFlowActive(const FlowState& flow) noexcept
    {
      return not flow.pending.empty() or not flow.dropped.empty();
    }

    std::unordered_map<Key, FlowState> m_Flows;
    std::unordered_set<Key> m_ActiveFlows;
    uint64_t m_NextGeneration{1};
    size_t m_DrainCursor{0};
    Queue<Entry> m_Completed{QueueCapacity};
    Queue<DroppedEntry> m_Dropped{QueueCapacity};
    std::atomic<bool> m_FlushScheduled{false};

   public:
    KeyedOrderedCompletionQueue() = default;
    KeyedOrderedCompletionQueue(const KeyedOrderedCompletionQueue&) = delete;
    KeyedOrderedCompletionQueue&
    operator=(const KeyedOrderedCompletionQueue&) = delete;

    /// Allocate the next monotonic ticket for `key` (must be called on the owning actor thread).
    Ticket
    AllocateTicket(const Key& key)
    {
      auto [it, inserted] = m_Flows.try_emplace(key);
      if (inserted)
        it->second.generation = m_NextGeneration++;
      return Ticket{.generation = it->second.generation, .seq = it->second.nextTicket++};
    }

    /// Discard a previously allocated ticket for `key` from any worker thread so
    /// Drain() skips it immediately instead of waiting for the reorder timeout.
    template <typename ScheduleFn>
    void
    Drop(const Key& key, Ticket ticket, ScheduleFn&& scheduleFlush)
    {
      // Still trigger a flush even if m_Dropped is full so the actor drains existing backlog and
      // advances any stalled gap.
      (void)m_Dropped.tryPushBack(DroppedEntry{.key = key, .ticket = ticket});
      if (not m_FlushScheduled.exchange(true, std::memory_order_seq_cst))
        scheduleFlush();
    }

    /// Submit a completed value for `key` from any worker thread and invoke scheduleFlush()
    /// at most once while a flush is already scheduled or running.
    template <typename ScheduleFn>
    void
    Complete(const Key& key, Ticket ticket, T value, ScheduleFn&& scheduleFlush)
    {
      if (m_Completed.tryPushBack(Entry{.key = key, .ticket = ticket, .value = std::move(value)})
          != QueueReturn::Success)
      {
        // Record the dropped ticket so Drain() can skip the missing sequence number immediately
        // instead of stalling subsequent completions for this flow.
        Drop(key, ticket, std::forward<ScheduleFn>(scheduleFlush));
        return;
      }
      if (not m_FlushScheduled.exchange(true, std::memory_order_seq_cst))
        scheduleFlush();
    }

    /// Drain all currently completed items and deliver ready entries in ticket order per key,
    /// interleaving across ready keys in round-robin order. Must be called on the owning actor
    /// thread from the scheduled flush callback.
    /// Returns the earliest deadline by which any stalled flow reorder gap will be skipped,
    /// or std::nullopt if no flow is waiting on a missing ticket, so callers can schedule an
    /// actor-thread retry at that deadline.
    template <typename DeliverFn>
    std::optional<TimePoint>
    Drain(DeliverFn&& deliver, TimePoint now = Clock::now())
    {
      std::vector<Key> readyKeys;
      while (true)
      {
        while (auto maybe = m_Dropped.tryPopFront())
        {
          auto it = m_Flows.find(maybe->key);
          if (it == m_Flows.end() or it->second.generation != maybe->ticket.generation)
            continue;
          auto& flow = it->second;
          if (maybe->ticket.seq >= flow.nextDeliverTicket)
          {
            flow.dropped.insert(maybe->ticket.seq);
            m_ActiveFlows.insert(maybe->key);
          }
        }

        while (auto maybe = m_Completed.tryPopFront())
        {
          auto it = m_Flows.find(maybe->key);
          if (it == m_Flows.end() or it->second.generation != maybe->ticket.generation)
            continue;
          if (maybe->ticket.seq >= it->second.nextDeliverTicket)
          {
            it->second.pending.emplace(maybe->ticket.seq, std::move(maybe->value));
            m_ActiveFlows.insert(maybe->key);
          }
        }

        readyKeys.clear();
        for (auto it = m_ActiveFlows.begin(); it != m_ActiveFlows.end();)
        {
          auto flowIt = m_Flows.find(*it);
          if (flowIt == m_Flows.end())
          {
            it = m_ActiveFlows.erase(it);
            continue;
          }
          auto& flow = flowIt->second;
          SkipStalledWindowIfNeeded(flow, now);
          if (not IsFlowActive(flow))
          {
            it = m_ActiveFlows.erase(it);
            continue;
          }
          if (not flow.pending.empty() and flow.pending.begin()->first <= flow.nextDeliverTicket)
          {
            readyKeys.push_back(*it);
          }
          ++it;
        }

        if (not readyKeys.empty())
        {
          util::DrainRoundRobinBuckets(
              readyKeys, m_DrainCursor, std::less<Key>{}, [&](const Key& key) {
                auto it = m_Flows.find(key);
                if (it == m_Flows.end())
                  return false;
                auto& flow = it->second;
                if (flow.pending.empty() or flow.pending.begin()->first > flow.nextDeliverTicket)
                  return false;
                auto node = flow.pending.extract(flow.pending.begin());
                if (node.key() == flow.nextDeliverTicket)
                  ++flow.nextDeliverTicket;
                deliver(std::move(node.mapped()));
                it = m_Flows.find(key);
                if (it == m_Flows.end())
                  return false;
                SkipStalledWindowIfNeeded(it->second, now);
                if (not IsFlowActive(it->second))
                {
                  m_ActiveFlows.erase(key);
                  return false;
                }
                return not it->second.pending.empty()
                    and it->second.pending.begin()->first <= it->second.nextDeliverTicket;
              });
        }

        m_FlushScheduled.store(false, std::memory_order_seq_cst);
        if (m_Completed.empty() and m_Dropped.empty())
          return NextGapDeadline();
        if (m_FlushScheduled.exchange(true, std::memory_order_seq_cst))
          return NextGapDeadline();
      }
    }

    /// Returns the earliest deadline by which any stalled flow reorder gap will be skipped,
    /// or std::nullopt if no flow is waiting on a missing ticket (owning actor thread only).
    std::optional<TimePoint>
    NextGapDeadline() const
    {
      std::optional<TimePoint> earliestDeadline;
      for (const auto& key : m_ActiveFlows)
      {
        const auto it = m_Flows.find(key);
        if (it == m_Flows.end())
          continue;
        const auto& flow = it->second;
        const auto earliest = EarliestBufferedTicket(flow);
        if (not earliest or *earliest <= flow.nextDeliverTicket or flow.gapSince == TimePoint{})
          continue;
        const auto deadline = flow.gapSince + MaxReorderDelay;
        if (not earliestDeadline or deadline < *earliestDeadline)
          earliestDeadline = deadline;
      }
      return earliestDeadline;
    }

    size_t
    FlowCount() const noexcept
    {
      return m_Flows.size();
    }

    size_t
    ActiveFlowCount() const noexcept
    {
      return m_ActiveFlows.size();
    }

    /// Returns true if any flow has a reorder gap that has reached MaxReorderDelay.
    bool
    HasStalledGap(TimePoint now = Clock::now()) const
    {
      const auto deadline = NextGapDeadline();
      return deadline.has_value() and now >= *deadline;
    }

    /// Remove per-key state for an expired or reset flow (owning actor thread only).
    void
    EraseKey(const Key& key)
    {
      m_Flows.erase(key);
      m_ActiveFlows.erase(key);
    }

    /// Remove flow entries for which keepKey(key) returns false (owning actor thread only).
    template <typename KeepPred>
    void
    PruneKeys(KeepPred&& keepKey)
    {
      std::erase_if(m_Flows, [&](const auto& kv) { return not keepKey(kv.first); });
      std::erase_if(m_ActiveFlows, [&](const auto& key) { return not keepKey(key); });
    }

    /// Release the scheduled-flush flag if dispatching onto the owning actor was skipped
    /// (for example, because the actor is no longer running).
    void
    CancelScheduledFlush()
    {
      m_FlushScheduled.store(false, std::memory_order_seq_cst);
    }
  };
}  // namespace llarp::thread
