#include <llarp/util/alloc.h>
#include <llarp/ev/ev.hpp>

#include <llarp/ev/tcp_handle.hpp>
#include <llarp/ev/udp_handle.hpp>

#include <llarp/util/logging.hpp>
#include <llarp/util/mem.hpp>
#include <llarp/util/str.hpp>
#include <array>
#include <cstddef>
#include <cstring>
#include <string_view>
#ifdef __linux__
#include <cerrno>
#include <sys/socket.h>
#endif

#ifdef USE_IO_URING
#include <llarp/ev/io_uring.hpp>
#else
#include <llarp/ev/libuv.hpp>
#endif
#include <llarp/net/net.hpp>

namespace llarp
{
  static auto logcat = log::Cat("evloop");

  EventLoop_ptr
  EventLoop::create(size_t threads, size_t queueLength)
  {
#ifdef USE_IO_URING
    return std::make_shared<llarp::io_uring::Loop>(queueLength, threads);
#else
    return std::make_shared<llarp::uv::Loop>(queueLength, threads);
#endif
  }

  const net::Platform*
  EventLoop::Net_ptr() const
  {
    return net::Platform::Default_ptr();
  }

  void
  TCPConnection::Untrack()
  {
    m_Pool.RemoveConn(shared_from_this());
  }

  void
  TCPAcceptor::Untrack()
  {
    m_Pool.RemoveConn(shared_from_this());
  }

  std::shared_ptr<TCPConnection>
  TCPAcceptor::MakeConn()
  {
    return m_Pool.MakeConnection(std::nullopt);
  }

  void
  TCPConnectionPool::RemoveConn(std::shared_ptr<TCPConnection> conn)
  {
    auto laddr = conn->LocalAddr();
    if (auto itr = m_Connections.find(laddr); itr != m_Connections.end())
      m_Connections.erase(itr);
  }

  void
  TCPConnectionPool::RemoveConn(std::shared_ptr<TCPAcceptor> acceptor)
  {
    auto maybe_laddr = acceptor->LocalAddr();
    if (not maybe_laddr)
      return;
    auto& laddr = *maybe_laddr;
    if (auto itr = m_Connections.find(laddr); itr != m_Connections.end())
      m_Connections.erase(itr);
  }

  TCPConnection::TCPConnection(TCPConnectionPool& pool) : m_Pool{pool}
  {}

  TCPAcceptor::TCPAcceptor(TCPConnectionPool& pool) : m_Pool{pool}
  {}

}  // namespace llarp

namespace llarp::detail
{
  SendMMsgResult
  udp_sendmmsg(int fd, const SockAddr& dest, std::span<const std::span<const byte_t>> bufs)
  {
#ifdef __linux__
    if (bufs.empty())
      return SendMMsgResult{.sent = 0, .would_block = false, .error = false};
    constexpr size_t StackBatch = 64;
    std::array<::mmsghdr, StackBatch> stack_msgs;
    std::array<::iovec, StackBatch> stack_iovs;
    std::vector<::mmsghdr> heap_msgs;
    std::vector<::iovec> heap_iovs;
    ::mmsghdr* msgs_ptr = nullptr;
    ::iovec* iovs_ptr = nullptr;
    if (bufs.size() <= StackBatch)
    {
      msgs_ptr = stack_msgs.data();
      iovs_ptr = stack_iovs.data();
    }
    else
    {
      heap_msgs.resize(bufs.size());
      heap_iovs.resize(bufs.size());
      msgs_ptr = heap_msgs.data();
      iovs_ptr = heap_iovs.data();
    }
    const int send_flags =
        static_cast<int>(static_cast<unsigned>(MSG_DONTWAIT) | static_cast<unsigned>(MSG_NOSIGNAL));
    auto* name =
        const_cast<void*>(reinterpret_cast<const void*>(static_cast<const sockaddr*>(dest)));
    const auto namelen = dest.sockaddr_len();
    for (size_t i = 0; i < bufs.size(); ++i)
    {
      msgs_ptr[i] = ::mmsghdr{};
      iovs_ptr[i].iov_base = const_cast<byte_t*>(bufs[i].data());
      iovs_ptr[i].iov_len = bufs[i].size();
      auto& hdr = msgs_ptr[i].msg_hdr;
      hdr.msg_name = name;
      hdr.msg_namelen = namelen;
      hdr.msg_iov = &iovs_ptr[i];
      hdr.msg_iovlen = 1;
    }

    size_t offset = 0;
    while (offset < bufs.size())
    {
      const int ret = ::sendmmsg(
          fd, msgs_ptr + offset, static_cast<unsigned int>(bufs.size() - offset), send_flags);
      if (ret < 0)
      {
        const int err = errno;
        if (err == EINTR)
          continue;
        if (err == EAGAIN or err == EWOULDBLOCK or err == ENOBUFS)
          return SendMMsgResult{.sent = offset, .would_block = true, .error = false};
        return SendMMsgResult{.sent = offset, .would_block = false, .error = true};
      }
      if (ret == 0)
        return SendMMsgResult{.sent = offset, .would_block = false, .error = true};
      offset += static_cast<size_t>(ret);
    }
    return SendMMsgResult{.sent = offset, .would_block = false, .error = false};
#else
    (void)fd;
    (void)dest;
    (void)bufs;
    return SendMMsgResult{.sent = 0, .would_block = true, .error = false};
#endif
  }
}  // namespace llarp::detail

namespace llarp
{
  runtime::Task<void>
  EventLoop::schedule()
  {
    if (inEventLoop())
    {
      wakeup();
      co_return;
    }
    co_await schedule_soon();
  }

  std::shared_ptr<uvw::Loop>
  EventLoop::MaybeGetUVWLoop()
  {
    return nullptr;
  }

  void
  EventLoop::spawn(runtime::Task<void> task)
  {
    auto h = task.release();
    if (not h)
      return;
    m_ActiveTasks->fetch_add(1, std::memory_order_relaxed);
    h.promise().owner_active = m_ActiveTasks;
    h.resume();
  }

  size_t
  EventLoop::active_tasks() const noexcept
  {
    return m_ActiveTasks->load(std::memory_order_acquire);
  }
}  // namespace llarp
