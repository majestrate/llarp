#ifdef WITH_IO_URING
#include <atomic>
#include <deque>
#include <stdexcept>
#include <unordered_map>
#include <llarp/net/sock_addr.hpp>
#include <llarp/ev/io_uring.hpp>
#include <liburing.h>
#include <sys/socket.h>

#include <ctime>
#include <sys/timerfd.h>
#include <llarp/runtime/actor.hpp>
#include <llarp/util/logging.hpp>
#include <llarp/net/ip_packet.hpp>
#include <llarp/vpn/platform.hpp>
#include <llarp/util/buffer.hpp>
#include <llarp/ev/ev.hpp>
#include <llarp/util/types.hpp>
#include <llarp/ev/udp_handle.hpp>

#include <new>
#include <queue>
#include <algorithm>

namespace llarp::io_uring
{
  auto cat = llarp::log::Cat("io_uring");

  /// Queue `h` without resuming it on the wrong thread. Returns true if the
  /// coroutine stays suspended (queued or destroyed on shutdown). Returns false
  /// only when the caller is already on the target thread and the queue is full.
  bool
  suspend_on_queue(
      llarp::thread::Queue<std::coroutine_handle<>>& queue,
      std::coroutine_handle<> h,
      bool on_target_thread)
  {
    if (queue.tryPushBack(h) == thread::QueueReturn::Success)
      return true;
    if (on_target_thread)
      return false;
    if (queue.pushBack(h) == thread::QueueReturn::Success)
      return true;
    if (h)
      h.destroy();
    return true;
  }

  class Resource : public std::enable_shared_from_this<Resource>
  {
   protected:
    Loop& m_Loop;

    void
    remove_from_loop()
    {
      m_Loop.remove_handles_where([self = this](const auto& ptr) { return ptr.get() == self; });
    }

   public:
    explicit Resource(Loop& loop) : m_Loop{loop}
    {}

    virtual ~Resource() = default;

    constexpr ::io_uring*
    ring()
    {
      return m_Loop.ring();
    };

    /// handle event completion.
    virtual void
    completed(int res) = 0;

    /// handle tagged event completion (defaults to untagged completed).
    virtual void
    completed(int res, uint64_t /*tag*/)
    {
      completed(res);
    }

    /// return if this resource should wake up tickers.
    virtual bool
    should_wake_tickers() const = 0;

    /// submit events to submission queue
    virtual void
    submit() = 0;

    /// shutdown operation
    virtual void
    shutdown() = 0;

    /// returns true if it is safe to remove this resource from the event loop.
    virtual bool
    done() const = 0;

    virtual std::string_view
    name() const = 0;
  };

  struct InFlightOp
  {
    std::shared_ptr<Resource> res;
    uint64_t tag{0};
  };

  class Submission
  {
    ::io_uring* m_Ring;
    std::shared_ptr<Resource> m_Res;

    ::io_uring_sqe*
    make_sqe(uint64_t tag = 0)
    {
      auto* sqe = io_uring_get_sqe(m_Ring);
      if (sqe == nullptr)
      {
        io_uring_submit(m_Ring);
        sqe = io_uring_get_sqe(m_Ring);
        if (sqe == nullptr)
          return nullptr;
      }
      auto* op = new InFlightOp{m_Res, tag};
      io_uring_sqe_set_data(sqe, op);
      return sqe;
    };

   public:
    Submission(Loop& loop, std::shared_ptr<Resource> res)
        : m_Ring{loop.ring()}, m_Res{std::move(res)}
    {}

    ~Submission()
    {
      io_uring_submit(m_Ring);
    }

    bool
    poll(int fd, short events, uint64_t tag = 0)
    {
      auto* sqe = make_sqe(tag);
      if (sqe == nullptr)
        return false;
      llarp::log::debug(cat, "poll() fd={} events={}", fd, int{events});
      io_uring_prep_poll_add(sqe, fd, events);
      return true;
    }

    bool
    sendmsg(int fd, const msghdr* msg, unsigned int flags, uint64_t tag = 0)
    {
      auto* sqe = make_sqe(tag);
      if (sqe == nullptr)
        return false;
      llarp::log::debug(cat, "sendmsg() fd={} flags={}", fd, flags);
      io_uring_prep_sendmsg(sqe, fd, msg, flags);
      return true;
    }

    bool
    recvmsg(int fd, msghdr* msg, unsigned int flags, uint64_t tag = 0)
    {
      auto* sqe = make_sqe(tag);
      if (sqe == nullptr)
        return false;
      llarp::log::debug(cat, "recvmsg() fd={} flags={}", fd, flags);
      io_uring_prep_recvmsg(sqe, fd, msg, flags);
      return true;
    }
  };

  class Poller : public EventLoopPoller, public Resource
  {
    struct Waiter
    {
      std::coroutine_handle<> handle{};
      bool ok = false;
    };

    int m_FD;
    bool m_Stop{false};
    bool m_Readable{false};
    Waiter* m_Waiter{nullptr};

    void
    ResumeWaiter(bool ok)
    {
      if (auto* w = std::exchange(m_Waiter, nullptr))
      {
        w->ok = ok;
        w->handle.resume();
      }
    }

    void
    poll()
    {
      if (m_Stop)
        return;
      Submission sub{m_Loop, shared_from_this()};
      sub.poll(m_FD, POLL_IN);
    }

   public:
    Poller(Loop& loop, int fd) : Resource{loop}, m_FD{fd}
    {}

    std::string_view
    name() const override
    {
      return "poller";
    }

    bool
    done() const override
    {
      return m_Stop;
    }

    void
    submit() override
    {
      poll();
    }

    void
    shutdown() override
    {
      m_Stop = true;
      ResumeWaiter(false);
    }

    runtime::Task<bool>
    Wait() override
    {
      if (m_Stop)
        co_return false;
      if (std::exchange(m_Readable, false))
        co_return true;

      struct Awaiter
      {
        Poller* self;
        Waiter waiter;

        bool
        await_ready() const noexcept
        {
          return false;
        }

        void
        await_suspend(std::coroutine_handle<> h) noexcept
        {
          waiter.handle = h;
          self->m_Waiter = &waiter;
        }

        bool
        await_resume() const noexcept
        {
          return waiter.ok;
        }
      };

      co_return co_await Awaiter{this, {}};
    }

    void
    completed(int res) override
    {
      if (m_Stop)
        return;

      if (res > 0)
      {
        if (m_Waiter)
        {
          m_Readable = false;
          ResumeWaiter(true);
        }
        else
        {
          m_Readable = true;
        }
      }

      if (res < 0)
        shutdown();
      else
        poll();
    }

    bool
    should_wake_tickers() const override
    {
      return not m_Stop;
    }

    void
    close() override
    {
      shutdown();
    }
  };

  struct UDPSocket : public llarp::UDPHandle, public Resource
  {
    static constexpr size_t ent_size = 1500;
    static constexpr size_t max_packets = 1024;
    struct buffer_inner
    {
      msghdr hdr{};
      iovec vec{};
      sockaddr_storage addr{};
      explicit buffer_inner(const SockAddr& dst, byte_t* ptr, size_t sz)
      {
        std::ranges::copy(
            std::span{
                reinterpret_cast<const byte_t*>(dst.operator const sockaddr*()),
                dst.sockaddr_len()},
            reinterpret_cast<byte_t*>(&addr));
        hdr.msg_name = &addr;
        hdr.msg_namelen = dst.sockaddr_len();
        hdr.msg_iov = &vec;
        hdr.msg_iovlen = 1;
        vec.iov_base = ptr;
        vec.iov_len = sz;
      };

      explicit buffer_inner(byte_t* ptr, size_t sz)
      {
        hdr.msg_name = &addr;
        hdr.msg_iov = &vec;
        hdr.msg_iovlen = 1;
        vec.iov_base = ptr;
        vec.iov_len = sz;
      }
    };

#pragma pack(1)
    struct send_buffer_t
    {
      std::array<byte_t, ent_size - sizeof(buffer_inner)> _buf{};
      buffer_inner inner;

      send_buffer_t(const send_buffer_t&) = delete;
      send_buffer_t&
      operator=(const send_buffer_t&) = delete;
      send_buffer_t(send_buffer_t&&) = delete;
      send_buffer_t&
      operator=(send_buffer_t&&) = delete;

      explicit send_buffer_t(const SockAddr& addr, byte_t* ptr, size_t sz)
          : inner{addr, _buf.data(), sz}
      {
        if (sz > size())
          throw std::range_error{
              fmt::format("send_buffer_t() buffer too big: {} > {}", sz, _buf.size())};
        std::ranges::copy(std::span{ptr, sz}, data());
      }

      explicit send_buffer_t(const SockAddr& addr) : inner{addr, _buf.data(), 0}
      {}

      constexpr size_t
      size() const
      {
        return _buf.size();
      }

      constexpr byte_t*
      data()
      {
        return _buf.data();
      }
      constexpr const msghdr*
      send_hdr() const
      {
        return &inner.hdr;
      }

      void
      set_addr(const SockAddr& dst)
      {
        std::ranges::copy(
            std::span{
                reinterpret_cast<const byte_t*>(dst.operator const sockaddr*()),
                dst.sockaddr_len()},
            reinterpret_cast<byte_t*>(&inner.addr));
        inner.hdr.msg_namelen = dst.sockaddr_len();
      }

      void
      copy_buffer(std::span<const byte_t> buf)
      {
        if (buf.size() > size())
          throw std::range_error{
              fmt::format("udp buffer too large: {} > {}", buf.size(), _buf.size())};
        inner.vec.iov_len = buf.size();
        std::ranges::copy(buf, data());
      }
    };

    struct recv_buffer_t
    {
      static constexpr size_t buffer_size = ent_size - sizeof(buffer_inner);
      std::array<byte_t, buffer_size> buf{};
      buffer_inner inner{buf.data(), buf.size()};

      constexpr byte_t*
      data()
      {
        return buf.data();
      }
      constexpr msghdr*
      recv_hdr()
      {
        return &inner.hdr;
      }

      SockAddr
      addr() const
      {
        return SockAddr{(const sockaddr&)inner.addr};
      }
    };
#pragma pack(0)

    struct UDPSender : public Resource
    {
      int m_FD{-1};
      std::deque<std::unique_ptr<send_buffer_t>> m_SendQueue;
      std::unordered_map<uint64_t, std::unique_ptr<send_buffer_t>> m_InFlight;
      uint64_t m_NextTag{1};
      bool m_Stop{false};
      UDPSender(Loop& loop) : Resource{loop}, m_SendQueue{}, m_InFlight{} {};

      void
      set_fd(int fd)
      {
        m_FD = fd;
      }

      void
      completed(int st) override
      {
        log::debug(cat, "udp send completion (untagged): fd={} result={}", m_FD, st);
        submit();
      }

      void
      completed(int st, uint64_t tag) override
      {
        log::debug(cat, "udp send completion: fd={} tag={} result={}", m_FD, tag, st);
        m_InFlight.erase(tag);
        submit();
      }

      std::string_view
      name() const override
      {
        return "UDPSender";
      }

      void
      submit() override
      {
        if (m_Stop || m_FD == -1)
          return;
        if (m_SendQueue.empty())
          return;
        Submission sub{m_Loop, shared_from_this()};
        while (not m_SendQueue.empty())
        {
          auto& front = m_SendQueue.front();
          const uint64_t tag = m_NextTag++;
          if (not sub.sendmsg(m_FD, front->send_hdr(), 0, tag))
            break;
          m_InFlight.emplace(tag, std::move(front));
          m_SendQueue.pop_front();
        }
      }

      void
      shutdown() override
      {
        m_Stop = true;
        m_FD = -1;
        m_SendQueue.clear();
      };

      bool
      done() const override
      {
        return m_Stop && m_InFlight.empty();
      }

      bool
      should_wake_tickers() const override
      {
        return false;
      }

      bool
      sendmsg(const SockAddr& to, std::span<const byte_t> pkt)
      {
        if (m_Stop || m_FD == -1)
          return false;
        log::debug(cat, "sendmsg fd={} to={} sz={}", m_FD, to, pkt.size());
        try
        {
          auto buf = std::make_unique<send_buffer_t>(to);
          buf->copy_buffer(pkt);
          m_SendQueue.emplace_back(std::move(buf));
        }
        catch (std::bad_alloc&)
        {
          log::warning(cat, "std::bad_alloc while doing UDPSocket::sendmsg()");
          return false;
        }
        catch (std::range_error&)
        {
          log::warning(cat, "UDPSender::sendmsg() packet too big: {}", pkt.size());
          return false;
        }
        return true;
      }
    };
    struct RecvWaiter
    {
      std::coroutine_handle<> handle{};
      std::vector<UDPPacket> packets;
    };

    std::shared_ptr<UDPSender> m_Sender;
    std::shared_ptr<EventLoopWakeup> m_SendWaker;
    SockAddr m_LocalAddr;
    std::unique_ptr<recv_buffer_t> m_RecvMsg{new recv_buffer_t{}};
    using buf_t = std::array<uint8_t, max_packets * recv_buffer_t::buffer_size>;
    std::unique_ptr<buf_t> m_Buf{new buf_t{}};
    int m_FD{-1};
    bool m_Done{false};
    thread::Queue<UDPPacket> m_RecvQueue{2048};
    std::atomic<RecvWaiter*> m_RecvWaiter{nullptr};

    runtime::Task<void>
    RunSendWaker()
    {
      auto waker = m_SendWaker;
      auto sender = std::weak_ptr<UDPSender>{m_Sender};
      while (co_await waker->Wait())
      {
        if (auto s = sender.lock())
          s->submit();
      }
    }

    runtime::Task<bool>
    SendAsync(SockAddr dest, std::vector<byte_t> buf)
    {
      auto self = shared_from_this();
      co_await m_Loop.schedule();
      if (m_Done or not m_Sender->sendmsg(dest, buf))
        co_return false;
      m_SendWaker->Trigger();
      co_return true;
    }

   public:
    explicit UDPSocket(Loop& loop) : llarp::UDPHandle{}, Resource{loop}
    {
      m_Sender = std::make_shared<UDPSender>(loop);
      m_SendWaker = m_Loop.make_waker();
      m_Loop.spawn(RunSendWaker());
    }

    ~UDPSocket() override
    {
      close();
    }

    bool
    listen(const SockAddr& addr) override
    {
      m_LocalAddr = addr;
      m_FD = ::socket(m_LocalAddr.Family(), SOCK_DGRAM, 0);
      if (m_FD == -1)
        return false;
      if (m_RecvBufferSize > 0)
      {
        const int rcvbuf = m_RecvBufferSize;
        if (::setsockopt(m_FD, SOL_SOCKET, SO_RCVBUF, &rcvbuf, sizeof(rcvbuf)) == -1)
        {
          llarp::log::warning(
              cat,
              "failed to set SO_RCVBUF={} on udp socket {}: {}",
              m_RecvBufferSize,
              m_LocalAddr,
              strerror(errno));
        }
        else
        {
          int actual = 0;
          socklen_t len = sizeof(actual);
          if (::getsockopt(m_FD, SOL_SOCKET, SO_RCVBUF, &actual, &len) == 0)
          {
            if (actual < m_RecvBufferSize)
              llarp::log::warning(
                  cat,
                  "udp socket {} SO_RCVBUF clamped by OS: requested={} actual={}",
                  m_LocalAddr,
                  m_RecvBufferSize,
                  actual);
            else
              llarp::log::debug(
                  cat,
                  "udp socket {} SO_RCVBUF: requested={} actual={}",
                  m_LocalAddr,
                  m_RecvBufferSize,
                  actual);
          }
        }

        const int sndbuf = m_RecvBufferSize;
        if (::setsockopt(m_FD, SOL_SOCKET, SO_SNDBUF, &sndbuf, sizeof(sndbuf)) == -1)
        {
          llarp::log::warning(
              cat,
              "failed to set SO_SNDBUF={} on udp socket {}: {}",
              m_RecvBufferSize,
              m_LocalAddr,
              strerror(errno));
        }
        else
        {
          int actual = 0;
          socklen_t len = sizeof(actual);
          if (::getsockopt(m_FD, SOL_SOCKET, SO_SNDBUF, &actual, &len) == 0)
          {
            if (actual < m_RecvBufferSize)
              llarp::log::warning(
                  cat,
                  "udp socket {} SO_SNDBUF clamped by OS: requested={} actual={}",
                  m_LocalAddr,
                  m_RecvBufferSize,
                  actual);
            else
              llarp::log::debug(
                  cat,
                  "udp socket {} SO_SNDBUF: requested={} actual={}",
                  m_LocalAddr,
                  m_RecvBufferSize,
                  actual);
          }
        }
      }
      if (auto err =
              ::bind(m_FD, m_LocalAddr.operator const sockaddr*(), m_LocalAddr.sockaddr_len());
          err < 0)
      {
        llarp::log::error(cat, "failed to bind udp socket to {}: {}", m_LocalAddr, strerror(errno));
        ::close(m_FD);
        m_FD = -1;
        errno = 0;
        return false;
      }
      m_Sender->set_fd(m_FD);
      submit();
      return true;
    }

    runtime::Task<bool>
    send(const SockAddr& dest, std::span<const byte_t> buf) override
    {
      return SendAsync(SockAddr{dest}, llarp::span_copy(buf));
    }

    runtime::Task<std::vector<UDPPacket>>
    recv() override
    {
      std::vector<UDPPacket> batch;
      while (auto maybe = m_RecvQueue.tryPopFront())
        batch.emplace_back(std::move(*maybe));
      if (not batch.empty() or m_Done)
        co_return batch;

      struct RecvAwaiter
      {
        UDPSocket* self;
        RecvWaiter waiter;

        bool
        await_ready() const noexcept
        {
          return false;
        }

        void
        await_suspend(std::coroutine_handle<> h) noexcept
        {
          waiter.handle = h;
          self->m_RecvWaiter.store(&waiter, std::memory_order_release);
        }

        std::vector<UDPPacket>
        await_resume() noexcept
        {
          return std::move(waiter.packets);
        }
      };

      co_return co_await RecvAwaiter{this, {}};
    }

    std::string_view
    name() const override
    {
      return "UDPSocket";
    }

    void
    submit() override
    {
      recvfrom();
    }

    void
    recvfrom()
    {
      if (m_Done || m_FD == -1)
        return;
      m_RecvMsg->recv_hdr()->msg_namelen = m_LocalAddr.sockaddr_len();
      Submission sub{m_Loop, shared_from_this()};
      sub.recvmsg(m_FD, m_RecvMsg->recv_hdr(), 0);
    }

    void
    completed(int result) override
    {
      if (result < 0)
      {
        log::error(cat, "udp socket fd={} closed: {}", m_FD, strerror(0 - result));
        close();
        return;
      }
      auto* vec = m_RecvMsg->recv_hdr()->msg_iov;
      auto addr = m_RecvMsg->addr();
      log::debug(cat, "udp socket recvmsg fd={} from={} result={}", m_FD, addr, result);
      try
      {
        if (result > 0)
        {
          OwnedBuffer _pkt{
              reinterpret_cast<const byte_t*>(vec->iov_base), static_cast<size_t>(result)};
          if (auto* w = m_RecvWaiter.exchange(nullptr, std::memory_order_acq_rel))
          {
            w->packets.emplace_back(UDPPacket{std::move(addr), std::move(_pkt)});
            w->handle.resume();
          }
          else
          {
            m_RecvQueue.tryPushBack(UDPPacket{std::move(addr), std::move(_pkt)});
          }
        }
      }
      catch (std::bad_alloc&)
      {
        log::warning(cat, "std::bad_alloc while doing UDPSocket::recvfrom()");
      }
      submit();
    };

    bool
    should_wake_tickers() const override
    {
      return not m_Done;
    }

    std::optional<int>
    file_descriptor() const override
    {
      if (m_FD == -1)
        return std::nullopt;
      return m_FD;
    }

    void
    close() override
    {
      m_Done = true;
      m_RecvQueue.disable();
      if (m_SendWaker)
        m_SendWaker->Stop();
      if (m_Sender)
        m_Sender->shutdown();
      if (auto* w = m_RecvWaiter.exchange(nullptr, std::memory_order_acq_rel))
        w->handle.resume();
      if (m_FD == -1)
        return;
      ::close(m_FD);
      m_FD = -1;
    }

    void
    shutdown() override
    {
      close();
    }

    std::optional<SockAddr>
    LocalAddr() const override
    {
      return m_LocalAddr;
    }

    bool
    done() const override
    {
      return m_Done;
    }
  };

  class Wakeup : public EventLoopWakeup, public Resource
  {
    struct Waiter
    {
      std::coroutine_handle<> handle{};
      bool ok = false;
    };

    std::array<std::atomic<int>, 2> m_Pipe{-1, -1};
    std::atomic_flag m_Flag;
    std::atomic<bool> m_Stopped{false};
    std::atomic<bool> m_Pending{false};
    std::atomic<Waiter*> m_Waiter{nullptr};
    const bool m_Ticker;

   public:
    Wakeup(Loop& loop, bool is_ticker) : Resource{loop}, m_Ticker{is_ticker}
    {
      int fds[2]{-1, -1};
      if (::pipe(fds) != 0)
        throw std::runtime_error{fmt::format("pipe(): {}", strerror(errno))};
      m_Pipe[0].store(fds[0], std::memory_order_release);
      m_Pipe[1].store(fds[1], std::memory_order_release);
      m_Flag.clear();
    }

    ~Wakeup() override
    {
      shutdown();
    }

    void
    completed(int result) override
    {
      if (result < 0)
      {
        const int rfd = m_Pipe[0].exchange(-1, std::memory_order_acq_rel);
        if (rfd != -1)
          ::close(rfd);
        m_Stopped.store(true, std::memory_order_release);
        if (auto* w = m_Waiter.exchange(nullptr, std::memory_order_acq_rel))
        {
          w->ok = false;
          w->handle.resume();
        }
        return;
      }
      const int rfd = m_Pipe[0].load(std::memory_order_acquire);
      if (rfd != -1)
      {
        int i{};
        if (::read(rfd, &i, sizeof(i)) < 0)
          return;
        m_Flag.clear(std::memory_order_release);
        submit();
        if (m_Stopped.load(std::memory_order_acquire))
        {
          if (auto* w = m_Waiter.exchange(nullptr, std::memory_order_acq_rel))
          {
            w->ok = false;
            w->handle.resume();
          }
          return;
        }
        if (auto* w = m_Waiter.exchange(nullptr, std::memory_order_acq_rel))
        {
          m_Pending.store(false, std::memory_order_release);
          w->ok = true;
          w->handle.resume();
        }
        else
        {
          m_Pending.store(true, std::memory_order_release);
        }
      }
    }

    bool
    should_wake_tickers() const override
    {
      return not m_Ticker;
    }

    std::string_view
    name() const override
    {
      return "wakep";
    }

    bool
    done() const override
    {
      return m_Pipe[1].load(std::memory_order_acquire) == -1
          and m_Pipe[0].load(std::memory_order_acquire) == -1;
    }

    void
    Stop() override
    {
      shutdown();
    }

    void
    shutdown() override
    {
      m_Stopped.store(true, std::memory_order_release);
      const int wfd = m_Pipe[1].exchange(-1, std::memory_order_acq_rel);
      if (wfd != -1)
        ::close(wfd);
      const int rfd = m_Pipe[0].exchange(-1, std::memory_order_acq_rel);
      if (rfd != -1)
        ::close(rfd);
      if (auto* w = m_Waiter.exchange(nullptr, std::memory_order_acq_rel))
      {
        w->ok = false;
        w->handle.resume();
      }
    }

    void
    Trigger() override
    {
      if (m_Stopped.load(std::memory_order_acquire))
        return;
      if (m_Flag.test_and_set(std::memory_order_acq_rel))
        return;
      const int wfd = m_Pipe[1].load(std::memory_order_acquire);
      if (wfd == -1)
        return;
      int i{1};
      [[maybe_unused]] const auto written = ::write(wfd, &i, sizeof(i));
    }

    runtime::Task<bool>
    Wait() override
    {
      if (m_Stopped.load(std::memory_order_acquire))
        co_return false;
      if (m_Loop.inEventLoop() and m_Pending.exchange(false, std::memory_order_acq_rel))
        co_return true;

      struct Awaiter
      {
        Wakeup* self;
        Waiter waiter;

        bool
        await_ready() const noexcept
        {
          return false;
        }

        bool
        await_suspend(std::coroutine_handle<> h) noexcept
        {
          waiter.handle = h;
          self->m_Waiter.store(&waiter, std::memory_order_release);
          if (self->m_Stopped.load(std::memory_order_acquire))
          {
            if (self->m_Waiter.exchange(nullptr, std::memory_order_acq_rel) == &waiter)
            {
              waiter.ok = false;
              return false;
            }
          }
          else if (
              self->m_Loop.inEventLoop()
              and self->m_Pending.exchange(false, std::memory_order_acq_rel))
          {
            if (self->m_Waiter.exchange(nullptr, std::memory_order_acq_rel) == &waiter)
            {
              waiter.ok = true;
              return false;
            }
          }
          return true;
        }

        bool
        await_resume() const noexcept
        {
          return waiter.ok;
        }
      };

      co_return co_await Awaiter{this, {}};
    }

    void
    submit() override
    {
      const int rfd = m_Pipe[0].load(std::memory_order_acquire);
      if (rfd == -1)
        return;
      Submission sub{m_Loop, shared_from_this()};
      sub.poll(rfd, POLL_IN);
    }
  };

  class Ticker final : public EventLoopTicker
  {
    struct Waiter
    {
      std::coroutine_handle<> handle{};
      bool ok = false;
    };

    bool m_Stopped{false};
    Waiter* m_Waiter{nullptr};

    void
    ResumeWaiter(bool ok)
    {
      if (auto* w = std::exchange(m_Waiter, nullptr))
      {
        w->ok = ok;
        w->handle.resume();
      }
    }

   public:
    void
    Tick()
    {
      if (m_Stopped)
      {
        ResumeWaiter(false);
        return;
      }
      ResumeWaiter(true);
    }

    runtime::Task<bool>
    Wait() override
    {
      if (m_Stopped)
        co_return false;

      struct Awaiter
      {
        Ticker* self;
        Waiter waiter;

        bool
        await_ready() const noexcept
        {
          return false;
        }

        void
        await_suspend(std::coroutine_handle<> h) noexcept
        {
          waiter.handle = h;
          self->m_Waiter = &waiter;
        }

        bool
        await_resume() const noexcept
        {
          return waiter.ok;
        }
      };

      co_return co_await Awaiter{this, {}};
    }

    void
    stop() override
    {
      m_Stopped = true;
      ResumeWaiter(false);
    }

    ~Ticker() override
    {
      stop();
    }
  };

  class Repeater : public EventLoopRepeater, public Resource
  {
    struct Waiter
    {
      std::coroutine_handle<> handle{};
      bool ok = false;
    };

    int m_FD;
    bool m_Oneshot;
    bool m_Stopped{false};
    bool m_Pending{false};
    Waiter* m_Waiter{nullptr};

    void
    ResumeWaiter(bool ok)
    {
      if (auto* w = std::exchange(m_Waiter, nullptr))
      {
        w->ok = ok;
        w->handle.resume();
      }
    }

   public:
    Repeater(Loop& loop, bool oneshot = false)
        : Resource{loop}, m_FD{timerfd_create(CLOCK_MONOTONIC, 0)}, m_Oneshot{oneshot}
    {
      if (m_FD == -1)
        throw std::runtime_error{fmt::format("timerfd_create(): {}", strerror(errno))};
    }

    ~Repeater() override
    {
      shutdown();
    }

    std::string_view
    name() const override
    {
      return "repeater";
    }

    void
    start(Duration_t interval) override
    {
      if (m_Stopped or m_FD == -1)
        return;
      const itimerspec timeout{to_timespec(interval), to_timespec(interval)};
      timerfd_settime(m_FD, 0, &timeout, nullptr);
      submit();
    }

    runtime::Task<bool>
    Wait() override
    {
      if (m_Stopped or m_FD == -1)
        co_return false;
      if (std::exchange(m_Pending, false))
        co_return true;

      struct Awaiter
      {
        Repeater* self;
        Waiter waiter;

        bool
        await_ready() const noexcept
        {
          return false;
        }

        void
        await_suspend(std::coroutine_handle<> h) noexcept
        {
          waiter.handle = h;
          self->m_Waiter = &waiter;
        }

        bool
        await_resume() const noexcept
        {
          return waiter.ok;
        }
      };

      co_return co_await Awaiter{this, {}};
    }

    void
    stop() override
    {
      shutdown();
      remove_from_loop();
    }

    void
    submit() override
    {
      if (m_FD == -1)
        return;
      Submission sub{m_Loop, shared_from_this()};
      sub.poll(m_FD, POLL_IN);
    }

    void
    completed(int res) override
    {
      if (res < 0 || m_FD == -1)
      {
        shutdown();
        return;
      }
      uint64_t val;
      if (::read(m_FD, &val, sizeof(val)) < 0)
      {
        shutdown();
        return;
      }
      if (m_Oneshot)
      {
        remove_from_loop();
        if (m_FD != -1)
        {
          ::close(m_FD);
          m_FD = -1;
        }
        m_Stopped = true;
        ResumeWaiter(true);
        return;
      }
      if (m_Waiter)
      {
        m_Pending = false;
        ResumeWaiter(true);
      }
      else
      {
        m_Pending = true;
      }
      if (m_FD != -1)
        submit();
    }

    bool
    should_wake_tickers() const override
    {
      return true;
    }

    void
    shutdown() override
    {
      m_Stopped = true;
      if (m_FD != -1)
      {
        ::close(m_FD);
        m_FD = -1;
      }
      ResumeWaiter(false);
    }

    bool
    done() const override
    {
      return m_FD == -1;
    }
  };

  namespace
  {
    template <typename Queue_t>
    void
    run_thread_worker(Queue_t queue, std::string name)
    {
      llarp::util::SetThreadName(name);
      llarp::log::info(cat, "running {} thread", name);
      auto drain = [&queue, &name]() {
        while (auto maybe = queue->tryPopFront())
        {
          if (*maybe)
          {
            log::debug(cat, "queue {} got entry", name);
            maybe->resume();
          }
        }
      };
      while (queue->enabled())
      {
        auto maybe = queue->popFrontWithTimeout(50ms);
        if (maybe && *maybe)
        {
          log::debug(cat, "queue {} got entry", name);
          maybe->resume();
          drain();
        }
      }
      drain();
      llarp::log::info(cat, "ending {} thread", name);
    }
  }  // namespace

  Loop::Loop(size_t queue_size, size_t worker_threads)
      : llarp::EventLoop{}, m_EventLoopThreadID{std::nullopt}, m_Now{llarp::time_now_ms()}
  {
    if (int err = ::io_uring_queue_init(1024, &m_Ring, 0); err < 0)
      throw std::runtime_error{fmt::format("io_uring_queue_init(): {}", strerror(-err))};
    m_RingInitialized = true;
    m_Run = false;
    m_WorkerThreads.reserve(worker_threads);
    m_LogicCalls = std::make_shared<AtomicQueue_t>(queue_size);
    m_DiskCalls = std::make_shared<AtomicQueue_t>(128);
    m_WorkCalls = std::make_shared<AtomicQueue_t>(256);
  }

  Loop::~Loop()
  {
    if (m_WorkCalls)
      m_WorkCalls->disable();
    for (auto& worker : m_WorkerThreads)
    {
      if (worker && worker->joinable())
        worker->join();
    }
    m_WorkerThreads.clear();
    if (m_WorkCalls)
    {
      while (auto maybe = m_WorkCalls->tryPopFront())
      {
        if (*maybe)
          maybe->resume();
      }
    }

    if (m_DiskCalls)
      m_DiskCalls->disable();
    if (m_DiskThread && m_DiskThread->joinable())
      m_DiskThread->join();
    m_DiskThread.reset();
    if (m_DiskCalls)
    {
      while (auto maybe = m_DiskCalls->tryPopFront())
      {
        if (*maybe)
          maybe->resume();
      }
    }

    for (auto& handle : m_Handles)
    {
      if (handle)
        handle->shutdown();
    }
    m_Handles.clear();
    m_Timers.clear();
    m_Tickers.clear();
    m_LogicWaker.reset();
    m_TickerWaker.reset();

    if (m_LogicCalls)
    {
      m_LogicCalls->disable();
      while (auto maybe = m_LogicCalls->tryPopFront())
      {
        if (*maybe)
          maybe->resume();
      }
    }

    if (m_RingInitialized)
    {
      ::io_uring_queue_exit(&m_Ring);
      m_RingInitialized = false;
    }
  }

  llarp_time_t
  Loop::time_now() const
  {
    return m_Now;
  }

  bool
  Loop::inEventLoop() const
  {
    if (not m_EventLoopThreadID)
      return false;
    return *m_EventLoopThreadID == std::this_thread::get_id();
  }

  void
  Loop::wakeup()
  {
    m_LogicWaker->Trigger();
  }

  void
  Loop::io_wakeup()
  {
    std::erase_if(m_Tickers, [](const auto& w) { return w.expired(); });
    for (auto& weak : m_Tickers)
    {
      if (auto t = weak.lock())
        t->Tick();
    }
  }

  runtime::Task<void>
  Loop::schedule_work()
  {
    struct WorkerAwaiter
    {
      Loop* self;

      bool
      await_ready() const noexcept
      {
        return not self->m_WorkCalls || not self->m_WorkCalls->enabled();
      }

      bool
      await_suspend(std::coroutine_handle<> h) const
      {
        log::debug(cat, "queue work");
        return suspend_on_queue(*self->m_WorkCalls, h, false);
      }

      void
      await_resume() const noexcept
      {}
    };
    co_await WorkerAwaiter{this};
  }

  runtime::Task<void>
  Loop::schedule_slow_work()
  {
    struct DiskAwaiter
    {
      Loop* self;

      bool
      await_ready() const noexcept
      {
        return not self->m_DiskCalls || not self->m_DiskCalls->enabled();
      }

      bool
      await_suspend(std::coroutine_handle<> h) const
      {
        return suspend_on_queue(*self->m_DiskCalls, h, false);
      }

      void
      await_resume() const noexcept
      {}
    };
    co_await DiskAwaiter{this};
  }

  std::shared_ptr<EventLoopTicker>
  Loop::make_ticker()
  {
    auto ticker = std::make_shared<Ticker>();
    spawn([](Loop* self, std::shared_ptr<Ticker> t) -> runtime::Task<void> {
      co_await self->schedule();
      self->m_Tickers.emplace_back(std::move(t));
    }(this, ticker));
    return ticker;
  }

  runtime::Task<void>
  Loop::schedule_soon()
  {
    struct SoonAwaiter
    {
      Loop* self;

      bool
      await_ready() const noexcept
      {
        return not self->m_LogicCalls || not self->m_LogicCalls->enabled();
      }

      bool
      await_suspend(std::coroutine_handle<> h) const
      {
        if (not suspend_on_queue(*self->m_LogicCalls, h, self->inEventLoop()))
          return false;
        if (self->m_LogicWaker)
          self->m_LogicWaker->Trigger();
        return true;
      }

      void
      await_resume() const noexcept
      {}
    };
    co_await SoonAwaiter{this};
  }

  runtime::Task<void>
  Loop::sleep(llarp_time_t delay_ms, runtime::Actor& resume_on)
  {
    co_await schedule();
    auto h = std::make_shared<Repeater>(*this, true);
    m_Handles.emplace_back(h);
    h->start(delay_ms);
    (void)co_await h->Wait();
    h->stop();
    co_await resume_on.schedule();
  }

  std::shared_ptr<EventLoopRepeater>
  Loop::make_repeater()
  {
    auto h = std::make_shared<Repeater>(*this);
    spawn([](Loop* self, std::shared_ptr<Repeater> r) -> runtime::Task<void> {
      co_await self->schedule();
      self->m_Timers.emplace_back(r);
      self->m_Handles.emplace_back(std::move(r));
    }(this, h));
    return h;
  }

  std::shared_ptr<EventLoopWakeup>
  Loop::make_waker()
  {
    auto h = std::make_shared<Wakeup>(*this, false);
    spawn([](Loop* self, std::shared_ptr<Wakeup> w) -> runtime::Task<void> {
      co_await self->schedule();
      self->m_Handles.emplace_back(w);
      w->submit();
    }(this, h));
    return h;
  }

  void
  Loop::flush_logic()
  {
    while (m_LogicCalls)
    {
      auto job = m_LogicCalls->tryPopFront();
      if (not job)
        break;
      if (*job)
        job->resume();
    }
  }

  runtime::Task<void>
  Loop::run_logic_waker()
  {
    auto waker = m_LogicWaker;
    while (waker && co_await waker->Wait())
      flush_logic();
  }

  runtime::Task<void>
  Loop::run_ticker_waker()
  {
    auto waker = m_TickerWaker;
    while (waker && co_await waker->Wait())
      io_wakeup();
  }

  runtime::Task<void>
  Loop::run_cleanup_handles()
  {
    auto cleanup_handles = make_repeater();
    cleanup_handles->start(1s);
    while (co_await cleanup_handles->Wait())
    {
      remove_handles_where([](auto h) {
        if (h)
          return h->done();
        return true;
      });
    }
  }

  void
  Loop::run()
  {
    m_Run = true;
    m_EventLoopThreadID = std::this_thread::get_id();
    llarp::util::SetThreadName("llarpd-mainloop");

    auto logic_waker = std::make_shared<Wakeup>(*this, false);
    auto ticker_waker = std::make_shared<Wakeup>(*this, true);
    m_LogicWaker = logic_waker;
    m_TickerWaker = ticker_waker;
    logic_waker->submit();
    ticker_waker->submit();
    spawn(run_logic_waker());
    spawn(run_ticker_waker());
    spawn(run_cleanup_handles());

    auto worker_threads = m_WorkerThreads.capacity();
    for (size_t idx = 0; idx < worker_threads; ++idx)
    {
      auto t = std::make_shared<std::thread>(
          [queue = m_WorkCalls]() { run_thread_worker(queue, "llarp-worker"); });
      m_WorkerThreads.push_back(t);
    }
    m_DiskThread = std::make_shared<std::thread>(
        [queue = m_DiskCalls]() { run_thread_worker(queue, "llarpd-disk"); });

    m_LogicWaker->Trigger();
    std::vector<std::shared_ptr<Wakeup>> wakeups;
    std::array<io_uring_cqe*, 128> events{};
    do
    {
      auto timeout = as_timespec(100ms);
      io_uring_cqe* cqe{nullptr};
      if (auto err = io_uring_wait_cqe_timeout(ring(), &cqe, &timeout))
      {
        if (err != 0 - ETIMEDOUT)
        {
          llarp::log::error(cat, "io_uring_wait_cqe_timeout(): {}", strerror(0 - err));
          break;
        }
      }
      m_Now = llarp::time_now_ms();
      if (cqe)
      {
        size_t num_events = io_uring_peek_batch_cqe(ring(), events.data(), events.size());
        log::debug(cat, "got {} events", num_events);
        for (size_t idx = 0; idx < num_events; ++idx)
        {
          cqe = events[idx];
          std::unique_ptr<InFlightOp> op{reinterpret_cast<InFlightOp*>(io_uring_cqe_get_data(cqe))};
          const int cqe_res = cqe->res;
          io_uring_cqe_seen(ring(), cqe);

          if (not op || not op->res)
            continue;
          auto resource = std::move(op->res);
          const uint64_t tag = op->tag;
          log::debug(cat, "event loop pump from {} res={}", resource->name(), cqe_res);

          // trigger tickers.
          if (resource->should_wake_tickers())
          {
            m_TickerWaker->Trigger();
          }
          // defer execution if this is a wakeup.
          if (auto wakeup_ptr = std::dynamic_pointer_cast<Wakeup>(resource))
          {
            wakeups.emplace_back(std::move(wakeup_ptr));
          }
          else
          {
            resource->completed(cqe_res, tag);
          }
          if (resource->done())
          {
            remove_handles_where([resource](auto h) { return h.get() == resource.get(); });
          }
        }
        // check for no more events to call wakeups.
        if (io_uring_peek_batch_cqe(ring(), &cqe, 1) == 0)
        {
          std::shared_ptr<Wakeup> ticker{nullptr};
          for (auto& waker : wakeups)
          {
            // if this is a normal waker call its completion handler otherwise defer calling it.
            if (waker->should_wake_tickers())
              waker->completed(1);
            else
              ticker = std::move(waker);
          }
          wakeups.clear();
          // call ticker wakeup last.
          if (ticker)
            ticker->completed(1);
        }
      }
      flush_logic();
    } while (m_Run.load() and not m_Handles.empty());

    if (m_WorkCalls)
      m_WorkCalls->disable();
    for (auto& worker : m_WorkerThreads)
    {
      if (worker && worker->joinable())
        worker->join();
    }

    m_WorkerThreads.clear();

    if (m_DiskCalls)
      m_DiskCalls->disable();
    if (m_DiskThread)
    {
      if (m_DiskThread->joinable())
        m_DiskThread->join();
      m_DiskThread = nullptr;
    }

    for (auto& handle : m_Handles)
    {
      if (handle)
        handle->shutdown();
    }
    m_Handles.clear();
    m_Timers.clear();
    m_Tickers.clear();

    m_LogicWaker = nullptr;
    m_TickerWaker = nullptr;
  }

  std::shared_ptr<UDPHandle>
  Loop::make_udp()
  {
    auto h = std::make_shared<UDPSocket>(*this);
    spawn([](Loop* self, std::shared_ptr<UDPSocket> s) -> runtime::Task<void> {
      co_await self->schedule();
      self->m_Handles.emplace_back(std::move(s));
    }(this, h));
    return h;
  }

  std::shared_ptr<EventLoopPoller>
  Loop::add_poller(int fd)
  {
    auto h = std::make_shared<Poller>(*this, fd);
    spawn([](Loop* self, std::shared_ptr<Poller> p) -> runtime::Task<void> {
      co_await self->schedule();
      self->m_Handles.emplace_back(p);
      p->submit();
    }(this, h));
    return h;
  }

  runtime::AsyncGenerator<net::IPPacket>
  Loop::add_network_interface(std::shared_ptr<llarp::vpn::NetworkInterface> netif)
  {
    if (not netif)
      co_return;
    int fd = netif->PollFD();
    log::info(cat, "adding network interface fd={}", fd);
    auto poller = add_poller(fd);
    if (not poller)
      co_return;
    spawn(
        [](std::weak_ptr<vpn::I_Packet_IO> weak_iface,
           std::weak_ptr<EventLoopPoller> weak_poller) -> runtime::Task<void> {
          co_await vpn::I_Packet_IO::WaitStop(std::move(weak_iface));
          if (auto p = weak_poller.lock())
            p->close();
        }(netif, poller));
    while (co_await poller->Wait())
    {
      for (auto pkt = netif->ReadNextPacket(); not pkt.empty(); pkt = netif->ReadNextPacket())
      {
        co_yield std::move(pkt);
        netif->MaybeWakeUpperLayers();
      }
    }
  }

  bool
  Loop::running() const
  {
    return m_Run.load();
  }

  void
  Loop::stop()
  {
    for (auto& weak : m_Timers)
    {
      if (auto handle = weak.lock())
        handle->shutdown();
    }
    m_Timers.clear();
    m_Run = false;
  }

  size_t
  Loop::num_worker_threads() const
  {
    return m_WorkerThreads.capacity();
  }
}  // namespace llarp::io_uring
#endif
