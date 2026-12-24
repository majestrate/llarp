#pragma once
#include <mutex>
#include <condition_variable>

namespace llarp::util
{
  /// Barrier class that blocks all threads until the high water mark of
  /// threads (set during construction) is reached, then releases them all.
  class Barrier
  {
    std::mutex mutex;
    std::condition_variable cv;
    unsigned pending;

   public:
    Barrier(unsigned threads);

    /// Returns true if *this* Block call is the one that releases all of
    /// them; returns false (i.e. after unblocking) if some other thread
    /// triggered the released.
    bool
    Block();
  };

}  // namespace llarp::util
