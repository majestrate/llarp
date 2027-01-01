#include <llarp/util/alloc.h>
#include <llarp/ev/ev.hpp>

#include <llarp/ev/tcp_handle.hpp>
#include <llarp/ev/udp_handle.hpp>

#include <llarp/util/logging.hpp>
#include <llarp/util/mem.hpp>
#include <llarp/util/str.hpp>
#include <algorithm>
#include <array>
#include <cerrno>
#include <cstddef>
#include <cstring>
#include <string_view>
#include <utility>
#ifdef __linux__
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
  namespace
  {
    SendMMsgSyscallFn g_sendmmsg_override{nullptr};
    RecvMMsgSyscallFn g_recvmmsg_override{nullptr};
  }  // namespace

  int
  call_sendmmsg(int fd, struct mmsghdr* msgvec, unsigned int vlen, int flags)
  {
    if (g_sendmmsg_override)
      return g_sendmmsg_override(fd, msgvec, vlen, flags);
#ifdef __linux__
    return ::sendmmsg(fd, msgvec, vlen, flags);
#else
    (void)fd;
    (void)msgvec;
    (void)vlen;
    (void)flags;
    errno = ENOSYS;
    return -1;
#endif
  }

  int
  call_recvmmsg(
      int fd, struct mmsghdr* msgvec, unsigned int vlen, int flags, struct timespec* timeout)
  {
    if (g_recvmmsg_override)
      return g_recvmmsg_override(fd, msgvec, vlen, flags, timeout);
#ifdef __linux__
    return ::recvmmsg(fd, msgvec, vlen, flags, timeout);
#else
    (void)fd;
    (void)msgvec;
    (void)vlen;
    (void)flags;
    (void)timeout;
    errno = ENOSYS;
    return -1;
#endif
  }

  SendMMsgSyscallFn
  inject_sendmmsg_mock(SendMMsgSyscallFn fn) noexcept
  {
    return std::exchange(g_sendmmsg_override, fn);
  }

  RecvMMsgSyscallFn
  inject_recvmmsg_mock(RecvMMsgSyscallFn fn) noexcept
  {
    return std::exchange(g_recvmmsg_override, fn);
  }

  SendMMsgResult
  udp_sendmmsg(int fd, const SockAddr& dest, std::span<const std::span<const byte_t>> bufs)
  {
#ifdef __linux__
    if (bufs.empty())
      return SendMMsgResult{.sent = 0, .would_block = false, .error = false};
    std::array<::mmsghdr, udp_sendmmsg_batch_size> msgs;
    std::array<::iovec, udp_sendmmsg_batch_size> iovs;
    const int send_flags =
        static_cast<int>(static_cast<unsigned>(MSG_DONTWAIT) | static_cast<unsigned>(MSG_NOSIGNAL));
    auto* name =
        const_cast<void*>(reinterpret_cast<const void*>(static_cast<const sockaddr*>(dest)));
    const auto namelen = dest.sockaddr_len();

    size_t total_sent = 0;
    while (total_sent < bufs.size())
    {
      const size_t chunk = std::min(bufs.size() - total_sent, udp_sendmmsg_batch_size);
      for (size_t i = 0; i < chunk; ++i)
      {
        msgs[i] = ::mmsghdr{};
        iovs[i].iov_base = const_cast<byte_t*>(bufs[total_sent + i].data());
        iovs[i].iov_len = bufs[total_sent + i].size();
        auto& hdr = msgs[i].msg_hdr;
        hdr.msg_name = name;
        hdr.msg_namelen = namelen;
        hdr.msg_iov = &iovs[i];
        hdr.msg_iovlen = 1;
      }

      size_t offset = 0;
      while (offset < chunk)
      {
        const int ret = call_sendmmsg(
            fd, msgs.data() + offset, static_cast<unsigned int>(chunk - offset), send_flags);
        if (ret < 0)
        {
          const int err = errno;
          if (err == EINTR)
            continue;
          if (err == EAGAIN or err == EWOULDBLOCK or err == ENOBUFS)
            return SendMMsgResult{.sent = total_sent + offset, .would_block = true, .error = false};
          return SendMMsgResult{.sent = total_sent + offset, .would_block = false, .error = true};
        }
        if (ret == 0)
          return SendMMsgResult{.sent = total_sent + offset, .would_block = false, .error = true};
        offset += static_cast<size_t>(ret);
      }
      total_sent += offset;
    }
    return SendMMsgResult{.sent = total_sent, .would_block = false, .error = false};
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
