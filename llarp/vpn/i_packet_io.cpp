#include <llarp/util/alloc.h>
#include <llarp/vpn/i_packet_io.hpp>

#include <utility>

namespace llarp::vpn
{
  I_Packet_IO::~I_Packet_IO()
  {
    Stop();
  }

  void
  I_Packet_IO::Start()
  {}

  runtime::Task<bool>
  I_Packet_IO::WritePackets(std::span<const std::span<const byte_t>> packets)
  {
    bool ok = true;
    for (const auto& buf : packets)
    {
      net::IPPacket pkt;
      if (not pkt.Load(buf) or not WritePacket(std::move(pkt)))
        ok = false;
    }
    co_return ok;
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

  runtime::Task<void>
  I_Packet_IO::WaitStop(std::weak_ptr<I_Packet_IO> weak_io)
  {
    struct WeakStopAwaiter
    {
      std::weak_ptr<I_Packet_IO> weak_io;

      bool
      await_ready() const noexcept
      {
        auto io = weak_io.lock();
        if (not io)
          return true;
        std::scoped_lock lock{io->m_StopMutex};
        return io->m_Stopped;
      }

      bool
      await_suspend(std::coroutine_handle<> h) const
      {
        if (auto io = weak_io.lock())
        {
          std::scoped_lock lock{io->m_StopMutex};
          if (not io->m_Stopped)
          {
            io->m_StopWaiters.push_back(h);
            return true;
          }
        }
        return false;
      }

      void
      await_resume() const noexcept
      {}
    };

    co_await WeakStopAwaiter{.weak_io = std::move(weak_io)};
  }
}  // namespace llarp::vpn
