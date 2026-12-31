#pragma once

#include <llarp/util/thread/queue_manager.hpp>
#include <llarp/util/thread/threading.hpp>

#include <array>
#include <limits>
#include <new>
#include <optional>
#include <vector>

namespace llarp::thread
{
  template <typename Type>
  class QueuePushGuard;
  template <typename Type>
  class QueuePopGuard;

  template <typename Type>
  class Queue
  {
    // This class provides a thread-safe, lock-free, fixed-size queue.
   public:
    static constexpr size_t Alignment = 64;

   private:
    Type* m_data;
    const std::array<char, Alignment - sizeof(Type*)> m_dataPadding;

    QueueManager m_manager;

    alignas(Alignment) util::AtomicWaiter m_popWaiter;
    alignas(Alignment) util::AtomicWaiter m_pushWaiter;

    friend QueuePopGuard<Type>;
    friend QueuePushGuard<Type>;

   public:
    explicit Queue(size_t capacity);

    ~Queue();

    Queue(const Queue&) = delete;
    Queue&
    operator=(const Queue&) = delete;

    // Push back to the queue, blocking until space is available (if
    // required). Will fail if the queue is disabled (or becomes disabled
    // while waiting for space on the queue).
    QueueReturn
    pushBack(const Type& value);

    QueueReturn
    pushBack(Type&& value);

    // Try to push back to the queue. Return false if the queue is full or
    // disabled.
    QueueReturn
    tryPushBack(const Type& value);

    QueueReturn
    tryPushBack(Type&& value);

    // Remove an element from the queue. Block until an element is available
    Type
    popFront();

    // Remove an element from the queue. Block until an element is available,
    // or return std::nullopt once the queue is disabled and empty.
    std::optional<Type>
    popFrontOrDisabled();

    // Remove an element from the queue. Block until an element is available
    // or until <timeout> microseconds have elapsed
    std::optional<Type>
    popFrontWithTimeout(std::chrono::microseconds timeout);

    std::optional<Type>
    tryPopFront();

    // Drain up to `maxItems` elements currently in the queue into `out` via emplace_back()
    // (for sequence containers) or emplace() (for queue adaptors).
    // Note this is not atomic: if other threads push during this call, the queue is not
    // guaranteed to be empty afterwards.
    template <typename Container>
    size_t
    drainTo(Container& out, size_t maxItems = std::numeric_limits<size_t>::max());

    // Drain up to `maxItems` elements currently in the queue into a vector, reserving up front.
    std::vector<Type>
    drain(size_t maxItems = std::numeric_limits<size_t>::max());

    // Remove all elements from the queue. Note this is not atomic, and if
    // other threads `pushBack` onto the queue during this call, the `size` of
    // the queue is not guaranteed to be 0.
    void
    removeAll();

    // Disable the queue. All push operations will fail "fast" (including
    // blocked operations). Calling this method on a disabled queue has no
    // effect.
    void
    disable();

    // Enable the queue. Calling this method on a disabled queue has no
    // effect.
    void
    enable();

    size_t
    capacity() const;

    size_t
    size() const;

    bool
    enabled() const;

    bool
    full() const;

    bool
    empty() const;
  };

  // Provide a guard class to provide exception safety for pushing to a queue.
  // On destruction, unless the `release` method has been called, will remove
  // and destroy all elements from the queue, putting the queue into an empty
  // state.
  template <typename Type>
  class QueuePushGuard
  {
   private:
    Queue<Type>* m_queue;
    uint32_t m_generation;
    uint32_t m_index;

   public:
    QueuePushGuard(Queue<Type>& queue, uint32_t generation, uint32_t index)
        : m_queue(&queue), m_generation(generation), m_index(index)
    {}

    ~QueuePushGuard();

    void
    release();
  };

  // Provide a guard class to provide exception safety for popping from a
  // queue. On destruction, this will pop the the given element from the
  // queue.
  template <typename Type>
  class QueuePopGuard
  {
   private:
    Queue<Type>& m_queue;
    uint32_t m_generation;
    uint32_t m_index;

   public:
    QueuePopGuard(Queue<Type>& queue, uint32_t generation, uint32_t index)
        : m_queue(queue), m_generation(generation), m_index(index)
    {}

    ~QueuePopGuard();
  };

  template <typename Type>
  Queue<Type>::Queue(size_t capacity) : m_data(nullptr), m_dataPadding(), m_manager(capacity)
  {
    if constexpr (alignof(Type) > __STDCPP_DEFAULT_NEW_ALIGNMENT__)
      m_data = static_cast<Type*>(
          ::operator new(capacity * sizeof(Type), std::align_val_t{alignof(Type)}));
    else
      m_data = static_cast<Type*>(::operator new(capacity * sizeof(Type)));
  }

  template <typename Type>
  Queue<Type>::~Queue()
  {
    removeAll();

    // We have already deleted the queue members above, free as (void *)
    if constexpr (alignof(Type) > __STDCPP_DEFAULT_NEW_ALIGNMENT__)
      ::operator delete(static_cast<void*>(m_data), std::align_val_t{alignof(Type)});
    else
      ::operator delete(static_cast<void*>(m_data));
  }

  template <typename Type>
  QueueReturn
  Queue<Type>::tryPushBack(const Type& value)
  {
    uint32_t generation = 0;
    uint32_t index = 0;

    // Sync point A
    //
    // reservePushIndex and commitPushIndex write with sequential consistency,
    // which synchronizes with AtomicWaiter's seq_cst waiter registration.

    QueueReturn retVal = m_manager.reservePushIndex(generation, index);

    if (retVal != QueueReturn::Success)
    {
      return retVal;
    }

    // Copy into the array. If the copy constructor throws, the pushGuard will
    // roll the reserve back.

    QueuePushGuard<Type> pushGuard(*this, generation, index);

    // Construct in place.
    ::new (static_cast<void*>(&m_data[index])) Type(value);

    pushGuard.release();

    m_manager.commitPushIndex(generation, index);

    m_popWaiter.notify_one();

    return QueueReturn::Success;
  }

  template <typename Type>
  QueueReturn
  Queue<Type>::tryPushBack(Type&& value)
  {
    uint32_t generation = 0;
    uint32_t index = 0;

    // Sync point A
    //
    // reservePushIndex and commitPushIndex write with sequential consistency,
    // which synchronizes with AtomicWaiter's seq_cst waiter registration.

    QueueReturn retVal = m_manager.reservePushIndex(generation, index);

    if (retVal != QueueReturn::Success)
    {
      return retVal;
    }

    // Copy into the array. If the copy constructor throws, the pushGuard will
    // roll the reserve back.

    QueuePushGuard<Type> pushGuard(*this, generation, index);

    Type& dummy = value;

    // Construct in place.
    ::new (&m_data[index]) Type(std::move(dummy));

    pushGuard.release();

    m_manager.commitPushIndex(generation, index);

    m_popWaiter.notify_one();

    return QueueReturn::Success;
  }

  template <typename Type>
  std::optional<Type>
  Queue<Type>::tryPopFront()
  {
    uint32_t generation;
    uint32_t index;

    QueueReturn retVal = m_manager.reservePopIndex(generation, index);

    if (retVal != QueueReturn::Success)
    {
      return {};
    }

    // Pop guard will (even if the move/copy constructor throws)
    // - destroy the original object
    // - update the queue
    // - notify any waiting pushers

    QueuePopGuard<Type> popGuard(*this, generation, index);
    return std::optional<Type>(std::move(m_data[index]));
  }

  template <typename Type>
  template <typename Container>
  size_t
  Queue<Type>::drainTo(Container& out, size_t maxItems)
  {
    if (maxItems == 0)
      return 0;
    if constexpr (requires {
                    out.reserve(size_t{});
                    out.size();
                  })
    {
      const size_t approx = size();
      if (approx > 0)
        out.reserve(out.size() + (approx < maxItems ? approx : maxItems));
    }
    size_t count = 0;
    while (count < maxItems)
    {
      auto maybe = tryPopFront();
      if (not maybe)
        break;
      if constexpr (requires { out.emplace_back(std::move(*maybe)); })
        out.emplace_back(std::move(*maybe));
      else
        out.emplace(std::move(*maybe));
      ++count;
    }
    return count;
  }

  template <typename Type>
  std::vector<Type>
  Queue<Type>::drain(size_t maxItems)
  {
    std::vector<Type> out;
    drainTo(out, maxItems);
    return out;
  }

  template <typename Type>
  QueueReturn
  Queue<Type>::pushBack(const Type& value)
  {
    for (;;)
    {
      QueueReturn retVal = tryPushBack(value);

      switch (retVal)
      {
        // Queue disabled.
        case QueueReturn::QueueDisabled:
        // We pushed the value back
        case QueueReturn::Success:
          return retVal;
        default:
          // continue on.
          break;
      }

      m_pushWaiter.wait([this]() { return full() && enabled(); });
    }
  }

  template <typename Type>
  QueueReturn
  Queue<Type>::pushBack(Type&& value)
  {
    for (;;)
    {
      // tryPushBack only moves from `value` after reserving a slot (returns Success).
      QueueReturn retVal = tryPushBack(std::move(value));  // NOLINT(bugprone-use-after-move)

      switch (retVal)
      {
        // Queue disabled.
        case QueueReturn::QueueDisabled:
        // We pushed the value back
        case QueueReturn::Success:
          return retVal;
        default:
          // continue on.
          break;
      }

      m_pushWaiter.wait([this]() { return full() && enabled(); });
    }
  }

  template <typename Type>
  Type
  Queue<Type>::popFront()
  {
    uint32_t generation = 0;
    uint32_t index = 0;
    while (m_manager.reservePopIndex(generation, index) != QueueReturn::Success)
    {
      m_popWaiter.wait([this]() { return empty(); });
    }

    QueuePopGuard<Type> popGuard(*this, generation, index);
    return Type(std::move(m_data[index]));
  }

  template <typename Type>
  std::optional<Type>
  Queue<Type>::popFrontOrDisabled()
  {
    uint32_t generation = 0;
    uint32_t index = 0;
    while (m_manager.reservePopIndex(generation, index) != QueueReturn::Success)
    {
      if (not enabled() && empty())
        return std::nullopt;

      m_popWaiter.wait([this]() { return empty() && enabled(); });
    }

    QueuePopGuard<Type> popGuard(*this, generation, index);
    return Type(std::move(m_data[index]));
  }

  template <typename Type>
  std::optional<Type>
  Queue<Type>::popFrontWithTimeout(std::chrono::microseconds timeout)
  {
    uint32_t generation = 0;
    uint32_t index = 0;
    if (m_manager.reservePopIndex(generation, index) == QueueReturn::Success)
    {
      QueuePopGuard<Type> popGuard(*this, generation, index);
      return Type(std::move(m_data[index]));
    }

    m_popWaiter.wait_for(timeout, [this]() { return empty() && enabled(); });

    if (m_manager.reservePopIndex(generation, index) == QueueReturn::Success)
    {
      QueuePopGuard<Type> popGuard(*this, generation, index);
      return Type(std::move(m_data[index]));
    }

    return std::nullopt;
  }

  template <typename Type>
  void
  Queue<Type>::removeAll()
  {
    size_t elemCount = size();

    uint32_t poppedItems = 0;

    while (poppedItems < elemCount)
    {
      uint32_t generation = 0;
      uint32_t index = 0;

      if (m_manager.reservePopIndex(generation, index) != QueueReturn::Success)
      {
        break;
      }

      m_data[index].~Type();
      m_manager.commitPopIndex(generation, index);
      ++poppedItems;
    }

    if (poppedItems > 0)
    {
      m_pushWaiter.notify_all();
    }
  }

  template <typename Type>
  void
  Queue<Type>::disable()
  {
    m_manager.disable();
    m_pushWaiter.notify_all();
    m_popWaiter.notify_all();
  }

  template <typename Type>
  void
  Queue<Type>::enable()
  {
    m_manager.enable();
  }

  template <typename Type>
  size_t
  Queue<Type>::capacity() const
  {
    return m_manager.capacity();
  }

  template <typename Type>
  size_t
  Queue<Type>::size() const
  {
    return m_manager.size();
  }

  template <typename Type>
  bool
  Queue<Type>::enabled() const
  {
    return m_manager.enabled();
  }

  template <typename Type>
  bool
  Queue<Type>::full() const
  {
    return (capacity() <= size());
  }

  template <typename Type>
  bool
  Queue<Type>::empty() const
  {
    return (0 >= size());
  }

  template <typename Type>
  QueuePushGuard<Type>::~QueuePushGuard()
  {
    if (m_queue)
    {
      // Thread currently has the cell at index/generation. Dispose of it.

      uint32_t generation = 0;
      uint32_t index = 0;

      while (m_queue->m_manager.reservePopForClear(generation, index, m_generation, m_index))
      {
        m_queue->m_data[index].~Type();

        m_queue->m_manager.commitPopIndex(generation, index);
      }

      // And release

      m_queue->m_manager.abortPushIndexReservation(m_generation, m_index);

      m_queue->m_pushWaiter.notify_all();
    }
  }

  template <typename Type>
  void
  QueuePushGuard<Type>::release()
  {
    m_queue = nullptr;
  }

  template <typename Type>
  QueuePopGuard<Type>::~QueuePopGuard()
  {
    m_queue.m_data[m_index].~Type();
    m_queue.m_manager.commitPopIndex(m_generation, m_index);

    // Notify a pusher
    m_queue.m_pushWaiter.notify_one();
  }

  /// Map a heap object pointer deterministically to a worker shard index in [0, num_shards).
  ///
  /// Why shard by object pointer:
  ///   Routing all work for a given Session / Path / TransitHop to the same worker shard
  ///   guarantees strict FIFO ordering per flow without mutexes or reorder queues, and avoids
  ///   cross-core cache-line bouncing on per-flow keys and queues.
  ///
  /// Why MurmurHash3's 64-bit fmix64 finalizer instead of raw `uintptr_t % num_shards` or
  /// `std::hash<const void*>`:
  ///   1. Heap allocations are aligned (typically 8, 16, or 64 bytes), so the low bits of `ptr`
  ///      are always zero; taking `uintptr_t % num_shards` for power-of-two shard counts (2, 4, 8)
  ///      would map every object onto shard 0.
  ///   2. In libstdc++ and libc++, `std::hash<const void*>` is implemented as the identity
  ///      function, which inherits the exact same low-bit alignment clustering.
  ///   3. MurmurHash3's finalizer (fmix32 on 32-bit pointers, fmix64 on 64-bit pointers) diffuses
  ///      all upper address bits uniformly into the low bits using native-width ALU ops with zero
  ///      branches or memory traffic, giving balanced shard distribution for any `num_shards`.
  size_t
  ShardForPointer(const void* ptr, size_t num_shards) noexcept;

}  // namespace llarp::thread
