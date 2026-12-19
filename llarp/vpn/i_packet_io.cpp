#include <llarp/util/alloc.h>
#include "i_packet_io.hpp"

#include <utility>

namespace llarp::vpn
{
  I_Packet_IO::~I_Packet_IO()
  {
    Stop();
  }

  void
  I_Packet_IO::Stop()
  {
    std::vector<std::coroutine_handle<>> waiters;
    {
      std::scoped_lock lock{m_StopMutex};
      if (m_Stopped)
        return;
      m_Stopped = true;
      waiters = std::exchange(m_StopWaiters, {});
    }
    for (auto h : waiters)
    {
      if (h)
        h.resume();
    }
  }

  runtime::Task<void>
  I_Packet_IO::WaitStop()
  {
    struct StopAwaiter
    {
      I_Packet_IO* io;

      bool
      await_ready() const noexcept
      {
        std::scoped_lock lock{io->m_StopMutex};
        return io->m_Stopped;
      }

      bool
      await_suspend(std::coroutine_handle<> h)
      {
        std::scoped_lock lock{io->m_StopMutex};
        if (io->m_Stopped)
          return false;
        io->m_StopWaiters.push_back(h);
        return true;
      }

      void
      await_resume() const noexcept
      {}
    };

    co_await StopAwaiter{.io = this};
  }
}  // namespace llarp::vpn
