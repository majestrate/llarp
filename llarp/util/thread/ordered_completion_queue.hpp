#pragma once

#include <llarp/util/fair_queue.hpp>
#include <llarp/util/thread/queue.hpp>

#include <atomic>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <functional>
#include <map>
#include <set>
#include <unordered_map>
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

    struct Entry
    {
      uint64_t ticket{0};
      T value;
    };

    uint64_t m_NextTicket{0};
    uint64_t m_NextDeliverTicket{0};
    std::map<uint64_t, T> m_Pending;
    Queue<Entry> m_Completed{QueueCapacity};
    std::atomic<bool> m_FlushScheduled{false};

    template <typename DeliverFn>
    void
    DrainContiguous(DeliverFn&& deliver)
    {
      while (not m_Pending.empty() and m_Pending.begin()->first <= m_NextDeliverTicket)
      {
        auto node = m_Pending.extract(m_Pending.begin());
        deliver(std::move(node.mapped()));
        if (node.key() == m_NextDeliverTicket)
          ++m_NextDeliverTicket;
      }
    }

    template <typename DeliverFn>
    void
    DeliverOne(uint64_t ticket, T value, DeliverFn&& deliver)
    {
      if (ticket <= m_NextDeliverTicket)
      {
        deliver(std::move(value));
        if (ticket == m_NextDeliverTicket)
          ++m_NextDeliverTicket;
        DrainContiguous(deliver);
        return;
      }

      m_Pending.emplace(ticket, std::move(value));
      if (m_Pending.size() >= MaxReorderWindow)
      {
        m_NextDeliverTicket = m_Pending.begin()->first;
        DrainContiguous(deliver);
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
        return;
      if (not m_FlushScheduled.exchange(true, std::memory_order_seq_cst))
        scheduleFlush();
    }

    /// Drain all currently completed items and deliver them in ticket order.
    /// Must be called on the owning actor thread from the scheduled flush callback.
    template <typename DeliverFn>
    void
    Drain(DeliverFn&& deliver)
    {
      while (true)
      {
        while (auto maybe = m_Completed.tryPopFront())
          DeliverOne(maybe->ticket, std::move(maybe->value), deliver);
        m_FlushScheduled.store(false, std::memory_order_seq_cst);
        if (m_Completed.empty())
          return;
        if (m_FlushScheduled.exchange(true, std::memory_order_seq_cst))
          return;
      }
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

    static void
    SkipStalledWindowIfNeeded(FlowState& flow, TimePoint now)
    {
      AdvancePastDropped(flow);
      if (flow.pending.empty() or flow.pending.begin()->first <= flow.nextDeliverTicket)
      {
        flow.gapSince = {};
        return;
      }
      if (flow.gapSince == TimePoint{})
        flow.gapSince = now;
      if (flow.pending.size() >= MaxReorderWindow or (now - flow.gapSince) >= MaxReorderDelay)
      {
        flow.nextDeliverTicket = flow.pending.begin()->first;
        flow.gapSince = {};
        AdvancePastDropped(flow);
      }
    }

    std::unordered_map<Key, FlowState> m_Flows;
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
        if (m_Dropped.tryPushBack(DroppedEntry{.key = key, .ticket = ticket})
            != QueueReturn::Success)
          return;
      }
      if (not m_FlushScheduled.exchange(true, std::memory_order_seq_cst))
        scheduleFlush();
    }

    /// Drain all currently completed items and deliver ready entries in ticket order per key,
    /// interleaving across ready keys in round-robin order. Must be called on the owning actor
    /// thread from the scheduled flush callback.
    template <typename DeliverFn>
    void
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
            flow.dropped.insert(maybe->ticket.seq);
          SkipStalledWindowIfNeeded(flow, now);
        }

        while (auto maybe = m_Completed.tryPopFront())
        {
          auto it = m_Flows.find(maybe->key);
          if (it == m_Flows.end() or it->second.generation != maybe->ticket.generation)
            continue;
          auto& flow = it->second;
          flow.pending.emplace(maybe->ticket.seq, std::move(maybe->value));
          SkipStalledWindowIfNeeded(flow, now);
        }

        readyKeys.clear();
        for (auto& [key, flow] : m_Flows)
        {
          SkipStalledWindowIfNeeded(flow, now);
          if (not flow.pending.empty() and flow.pending.begin()->first <= flow.nextDeliverTicket)
          {
            readyKeys.push_back(key);
          }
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
                return not it->second.pending.empty()
                    and it->second.pending.begin()->first <= it->second.nextDeliverTicket;
              });
        }

        m_FlushScheduled.store(false, std::memory_order_seq_cst);
        if (m_Completed.empty() and m_Dropped.empty())
          return;
        if (m_FlushScheduled.exchange(true, std::memory_order_seq_cst))
          return;
      }
    }

    /// Remove per-key state for an expired or reset flow (owning actor thread only).
    void
    EraseKey(const Key& key)
    {
      m_Flows.erase(key);
    }

    /// Remove flow entries for which keepKey(key) returns false (owning actor thread only).
    template <typename KeepPred>
    void
    PruneKeys(KeepPred&& keepKey)
    {
      std::erase_if(m_Flows, [&](const auto& kv) { return not keepKey(kv.first); });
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
