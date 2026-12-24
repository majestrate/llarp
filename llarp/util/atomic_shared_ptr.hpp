#pragma once

#include <atomic>
#include <memory>

#if !(defined(__cpp_lib_atomic_shared_ptr) && __cpp_lib_atomic_shared_ptr >= 201711L)
#include <mutex>
#include <utility>
#endif

namespace llarp::util
{
#if defined(__cpp_lib_atomic_shared_ptr) && __cpp_lib_atomic_shared_ptr >= 201711L
  template <typename T>
  using AtomicSharedPtr = std::atomic<std::shared_ptr<T>>;
#else
  /// Fallback for standard libraries (e.g. LLVM libc++) that do not yet
  /// implement std::atomic<std::shared_ptr<T>> (P0718R2).
  template <typename T>
  class AtomicSharedPtr
  {
    mutable std::mutex m_Mutex;
    std::shared_ptr<T> m_Ptr;

   public:
    AtomicSharedPtr() noexcept = default;
    explicit AtomicSharedPtr(std::shared_ptr<T> desired) noexcept : m_Ptr{std::move(desired)}
    {}

    AtomicSharedPtr(const AtomicSharedPtr&) = delete;
    AtomicSharedPtr&
    operator=(const AtomicSharedPtr&) = delete;

    std::shared_ptr<T>
    load(std::memory_order = std::memory_order_seq_cst) const noexcept
    {
      std::scoped_lock lock{m_Mutex};
      return m_Ptr;
    }

    void
    store(std::shared_ptr<T> desired, std::memory_order = std::memory_order_seq_cst) noexcept
    {
      std::shared_ptr<T> old;
      {
        std::scoped_lock lock{m_Mutex};
        old = std::move(m_Ptr);
        m_Ptr = std::move(desired);
      }
    }

    std::shared_ptr<T>
    exchange(std::shared_ptr<T> desired, std::memory_order = std::memory_order_seq_cst) noexcept
    {
      std::scoped_lock lock{m_Mutex};
      return std::exchange(m_Ptr, std::move(desired));
    }
  };
#endif
}  // namespace llarp::util
