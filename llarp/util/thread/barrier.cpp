#include <llarp/util/thread/barrier.hpp>

namespace llarp::util
{
  Barrier::Barrier(unsigned threads) : pending{threads}
  {}

  bool
  Barrier::Block()
  {
    std::unique_lock lock{mutex};
    if (pending == 1)
    {
      pending = 0;
      lock.unlock();
      cv.notify_all();
      return true;
    }
    else if (pending > 1)
    {
      pending--;
    }
    cv.wait(lock, [this] { return !pending; });
    return false;
  }
}  // namespace llarp::util
