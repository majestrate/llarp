#pragma once

#include <llarp/util/thread/queue.hpp>

#include <atomic>
#include <cstddef>
#include <cstdint>
#include <map>
#include <utility>

namespace llarp::thread
{
  /// Lock-free producer -> actor-thread ordered completion queue.
  ///
  /// Producers complete work out of order on worker threads and submit results with
  /// monotonically allocated tickets via Complete(). A single coalesced flush on the
  /// owning actor thread drains completions via Drain() and invokes the caller's
  /// delivery callback in ticket order. If a gap exceeds MaxReorderWindow entries,
  /// the missing ticket is skipped so a dropped completion can never stall delivery.
  template <typename T, size_t QueueCapacity = 4096, size_t MaxReorderWindow = 64>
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
      {
        return;
      }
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
}  // namespace llarp::thread
