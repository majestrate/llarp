#pragma once
#include <llarp/ev/ev.hpp>
#include <llarp/constants/platform.hpp>
#include <llarp/util/buffer.hpp>
#include <llarp/net/sock_addr.hpp>
#include <concepts>
#include <ranges>
#include <span>
#include <type_traits>
#include <vector>

namespace llarp
{
  namespace detail
  {
    struct SendMMsgResult
    {
      size_t sent{0};
      bool would_block{false};
      bool error{false};
    };

    SendMMsgResult
    udp_sendmmsg(int fd, const SockAddr& dest, std::span<const std::span<const byte_t>> bufs);
  }  // namespace detail

  struct UDPPacket
  {
    SockAddr from;
    OwnedBuffer buf;
  };

  // Base type for UDP handling; constructed via EventLoop::make_udp().
  struct UDPHandle
  {
    // Starts listening for incoming UDP packets on the given address. Returns true on success,
    // false if the address could not be bound.
    virtual bool
    listen(const SockAddr& addr) = 0;

    // Sends a packet to the given recipient asynchronously. Returns true if the send was queued/
    // performed, false if it could not be performed.
    // If listen hasn't been called then a random IP/port will be used.
    virtual runtime::Task<bool>
    send(const SockAddr& dest, std::span<const byte_t> buf) = 0;

    // Sends a batch of packets to the given recipient asynchronously.
    // On Linux, uses sendmmsg directly when an fd is available; otherwise loops over send().
    virtual runtime::Task<bool>
    SendMMsg(const SockAddr& dest, std::span<const std::span<const byte_t>> bufs)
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

    // Convenience range overload forwarding any range of packet buffers to SendMMsg.
    template <std::ranges::input_range Range>
      requires(
          not std::same_as<std::remove_cvref_t<Range>, std::span<const std::span<const byte_t>>>
          and std::convertible_to<std::ranges::range_reference_t<Range>, std::span<const byte_t>>)
    runtime::Task<bool>
    SendMMsg(const SockAddr& dest, Range&& bufs)
    {
      if constexpr (
          std::ranges::contiguous_range<Range>
          and std::
              same_as<std::remove_cv_t<std::ranges::range_value_t<Range>>, std::span<const byte_t>>)
      {
        co_return co_await SendMMsg(dest, std::span<const std::span<const byte_t>>{bufs});
      }
      else
      {
        std::vector<std::span<const byte_t>> batch;
        if constexpr (std::ranges::sized_range<Range>)
          batch.reserve(std::ranges::size(bufs));
        for (const auto& buf : bufs)
          batch.emplace_back(buf);
        co_return co_await SendMMsg(dest, std::span<const std::span<const byte_t>>{batch});
      }
    }

    // Suspends until one or more incoming UDP packets are available on the event loop thread.
    // Returns an empty vector when the socket is closed.
    virtual runtime::Task<std::vector<UDPPacket>>
    recv() = 0;

    using DirectRecvBatch_t = std::vector<std::tuple<SockAddr, std::vector<byte_t>>>;
    using DirectRecvCallback_t = std::function<void(DirectRecvBatch_t)>;

    // Optional fast path: delivers received batches directly from the UDP reader thread to the
    // caller (e.g., ILinkLayer::EnqueueRecv), bypassing the event loop wakeup and intermediate
    // queue copy. Must be called before listen(). Returns true if supported.
    virtual bool
    set_direct_recv_callback(DirectRecvCallback_t)
    {
      return false;
    }

    // Closes the listening UDP socket (if opened); this is typically called (automatically) during
    // destruction.  Does nothing if the UDP socket is already closed.
    virtual void
    close() = 0;

    // Returns the file descriptor of the socket, if available.  This generally exists only after
    // listen() has been called, and never exists on Windows.
    virtual std::optional<int>
    file_descriptor() const
    {
      return std::nullopt;
    }

    /// returns the local address we are bound on
    virtual std::optional<SockAddr>
    LocalAddr() const = 0;

    // Sets the desired SO_RCVBUF size in bytes for the UDP socket (0 = OS default).
    // Must be called before listen().
    void
    set_recv_buffer_size(int bytes)
    {
      m_RecvBufferSize = bytes;
    }

    int
    recv_buffer_size() const
    {
      return m_RecvBufferSize;
    }

    // Base class destructor
    virtual ~UDPHandle() = default;

   protected:
    UDPHandle() = default;

    int m_RecvBufferSize = 0;
  };
}  // namespace llarp
