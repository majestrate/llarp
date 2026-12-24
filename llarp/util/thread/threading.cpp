#include <llarp/util/alloc.h>
#include <llarp/util/thread/threading.hpp>

#include <llarp/util/logging.hpp>
#include <climits>
#include <cstdlib>
#include <cstring>

#ifdef __linux__
#include <linux/futex.h>
#include <sys/syscall.h>
#endif

#ifdef POSIX
#include <pthread.h>
#if defined(__FreeBSD__) || defined(__NetBSD__) || defined(__OpenBSD__)
#include <pthread_np.h>
#endif
#endif

namespace llarp::util
{
  void
  AtomicWaiter::unregister() noexcept
  {
    uint64_t s = m_state.load(std::memory_order_relaxed);
    for (;;)
    {
      const auto waiters = static_cast<uint32_t>(s) - 1U;
      auto unnotified = static_cast<uint32_t>(s >> UNNOTIFIED_SHIFT);
      if (unnotified > waiters)
        unnotified = waiters;
      const uint64_t next = (static_cast<uint64_t>(unnotified) << UNNOTIFIED_SHIFT) | waiters;
      if (m_state.compare_exchange_weak(
              s, next, std::memory_order_acq_rel, std::memory_order_relaxed))
        return;
    }
  }

  void
  AtomicWaiter::wait_epoch(uint32_t expected) noexcept
  {
#ifdef __linux__
    static_assert(
        sizeof(std::atomic<uint32_t>) == sizeof(uint32_t)
        && alignof(std::atomic<uint32_t>) == alignof(uint32_t)
        && std::atomic<uint32_t>::is_always_lock_free);
    ::syscall(
        SYS_futex,
        reinterpret_cast<uint32_t*>(&m_epoch),
        FUTEX_WAIT_PRIVATE,
        expected,
        nullptr,
        nullptr,
        0);
#else
    std::unique_lock lock{m_mutex};
    m_cv.wait(
        lock, [this, expected] { return m_epoch.load(std::memory_order_acquire) != expected; });
#endif
  }

  void
  AtomicWaiter::wait_epoch_for(uint32_t expected, std::chrono::microseconds timeout) noexcept
  {
    if (timeout <= std::chrono::microseconds::zero())
      return;
#ifdef __linux__
    struct timespec ts{};
    ts.tv_sec = static_cast<time_t>(timeout.count() / 1'000'000);
    ts.tv_nsec = static_cast<long>((timeout.count() % 1'000'000) * 1000);
    ::syscall(
        SYS_futex,
        reinterpret_cast<uint32_t*>(&m_epoch),
        FUTEX_WAIT_PRIVATE,
        expected,
        &ts,
        nullptr,
        0);
#else
    std::unique_lock lock{m_mutex};
    m_cv.wait_for(lock, timeout, [this, expected] {
      return m_epoch.load(std::memory_order_acquire) != expected;
    });
#endif
  }

  void
  AtomicWaiter::wake_one() noexcept
  {
#ifdef __linux__
    ::syscall(
        SYS_futex,
        reinterpret_cast<uint32_t*>(&m_epoch),
        FUTEX_WAKE_PRIVATE,
        1,
        nullptr,
        nullptr,
        0);
#else
    {
      std::scoped_lock lock{m_mutex};
    }
    m_cv.notify_one();
#endif
  }

  void
  AtomicWaiter::wake_all() noexcept
  {
#ifdef __linux__
    ::syscall(
        SYS_futex,
        reinterpret_cast<uint32_t*>(&m_epoch),
        FUTEX_WAKE_PRIVATE,
        INT_MAX,
        nullptr,
        nullptr,
        0);
#else
    {
      std::scoped_lock lock{m_mutex};
    }
    m_cv.notify_all();
#endif
  }

  void
  AtomicWaiter::notify_one() noexcept
  {
    uint64_t s = m_state.load(std::memory_order_seq_cst);
    for (;;)
    {
      if ((s >> UNNOTIFIED_SHIFT) == 0)
        return;
      const uint64_t next = s - UNNOTIFIED_INC;
      if (m_state.compare_exchange_weak(
              s, next, std::memory_order_acq_rel, std::memory_order_acquire))
      {
        m_epoch.fetch_add(1, std::memory_order_acq_rel);
        wake_one();
        return;
      }
    }
  }

  void
  AtomicWaiter::notify_all() noexcept
  {
    uint64_t s = m_state.load(std::memory_order_seq_cst);
    for (;;)
    {
      const auto waiters = static_cast<uint32_t>(s & WAITER_MASK);
      if (waiters == 0)
        return;
      const auto next = static_cast<uint64_t>(waiters);
      if (m_state.compare_exchange_weak(
              s, next, std::memory_order_acq_rel, std::memory_order_acquire))
      {
        m_epoch.fetch_add(1, std::memory_order_acq_rel);
        wake_all();
        return;
      }
    }
  }

  void
  SetThreadName(const std::string& name)
  {
#if defined(POSIX)
#if defined(__FreeBSD__) || defined(__NetBSD__) || defined(__OpenBSD__)
    /* on bsd this function has void return type */
    pthread_set_name_np(pthread_self(), name.c_str());
#else
#if defined(__MACH__)
    const int rc = pthread_setname_np(name.c_str());
// API present upstream since v2.11.3 and imported downstream
// in CR 8158 <https://www.illumos.org/issues/8158>
// We only use the native function on Microsoft C++ builds
#elif defined(__linux__) || defined(__sun)
    const int rc = pthread_setname_np(pthread_self(), name.c_str());
#else
#error "unsupported platform"
#endif
    if (rc)
    {
      static auto logcat = log::Cat("threading");
      log::error(
          logcat,
          "Failed to set thread name to {} errno = {} errstr = {}",
          name,
          rc,
          ::strerror(rc));
    }
#endif
#else
    static auto logcat = log::Cat("threading");
    log::info(logcat, "Thread name setting not supported on this platform");
    (void)name;
#endif
  }

  void
  NullMutex::lock() const
  {
#ifdef LOKINET_DEBUG
    if (!m_id)
    {
      m_id = std::this_thread::get_id();
    }
    else if (*m_id != std::this_thread::get_id())
    {
      std::cerr << "NullMutex " << this << " was used across threads: locked by "
                << std::this_thread::get_id() << " and was previously locked by " << *m_id << "\n";
      // if you're encountering this abort() call, you may have discovered a
      // case where a NullMutex should be reverted to a "real mutex"
      std::abort();
    }
#endif
  }

  void
  NullMutex::unlock() const
  {}

  NullLock::NullLock(NullMutex& mtx)
  {
    mtx.lock();
  }

  NullLock::~NullLock()
  {
    (void)this;  // trick clang-tidy
  }

  Semaphore::Semaphore(size_t count) : m_count(count)
  {}

  void
  Semaphore::notify()
  {
    {
      std::scoped_lock<std::mutex> lock(m_mutex);
      m_count++;
    }
    m_cv.notify_one();
  }

  void
  Semaphore::wait()
  {
    std::unique_lock lock{m_mutex};
    m_cv.wait(lock, [this] { return m_count > 0; });
    m_count--;
  }

  bool
  Semaphore::waitFor(std::chrono::microseconds timeout)
  {
    std::unique_lock lock{m_mutex};
    if (!m_cv.wait_for(lock, timeout, [this] { return m_count > 0; }))
      return false;

    m_count--;
    return true;
  }

  pid_t
  GetPid()
  {
    return ::getpid();
  }

}  // namespace llarp::util
