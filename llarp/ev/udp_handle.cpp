#include <llarp/ev/udp_handle.hpp>

namespace llarp
{
  std::optional<detail::SendMMsgResult>
  UDPHandle::TrySendMMsg(const SockAddr& dest, std::span<const std::span<const byte_t>> bufs)
  {
    if constexpr (llarp::platform::is_linux)
    {
      if (auto maybe_fd = file_descriptor())
        return detail::udp_sendmmsg(*maybe_fd, dest, bufs);
    }
    return std::nullopt;
  }

  runtime::Task<bool>
  UDPHandle::SendMMsg(const SockAddr& dest, std::span<const std::span<const byte_t>> bufs)
  {
    if (bufs.empty())
      co_return true;

    bool ok = true;
    if constexpr (llarp::platform::is_linux)
    {
      if (auto maybe_fd = file_descriptor())
      {
        const auto res = detail::udp_sendmmsg(*maybe_fd, dest, bufs);
        if (res.error)
          co_return false;
        if (res.would_block)
        {
          for (size_t i = res.sent; i < bufs.size(); ++i)
          {
            if (not co_await send(dest, bufs[i]))
              ok = false;
          }
          co_return ok;
        }
        co_return true;
      }
    }
    for (const auto& buf : bufs)
    {
      if (not co_await send(dest, buf))
        ok = false;
    }
    co_return ok;
  }

  bool
  UDPHandle::set_direct_recv_callback(DirectRecvCallback_t)
  {
    return false;
  }

  std::optional<int>
  UDPHandle::file_descriptor() const
  {
    return std::nullopt;
  }

  void
  UDPHandle::set_recv_buffer_size(int bytes)
  {
    m_RecvBufferSize = bytes;
  }

  int
  UDPHandle::recv_buffer_size() const
  {
    return m_RecvBufferSize;
  }
}  // namespace llarp
