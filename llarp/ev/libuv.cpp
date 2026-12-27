#ifdef WITH_LIBUV
#include <llarp/util/alloc.h>
#include <llarp/ev/libuv.hpp>
#include <deque>
#include <llarp/ev/tcp_handle.hpp>

#include <system_error>
#include <uv.h>
#include <memory>
#include <stdexcept>
#include <thread>
#include <type_traits>
#include <cstring>
#include <unistd.h>
#include <netinet/udp.h>

#include <llarp/runtime/actor.hpp>
#include <llarp/util/atomic_shared_ptr.hpp>
#include <llarp/util/thread/queue.hpp>
#include <llarp/vpn/platform.hpp>
#include <llarp/util/fd.hpp>
#include <llarp/util/logging.hpp>
#include <uvw.hpp>

#ifdef __APPLE__
#ifndef MSG_NOSIGNAL
#define MSG_NOSIGNAL 0
#endif
#ifndef MSG_WAITFORONE
#define MSG_WAITFORONE 0
#endif
struct mmsghdr
{
  struct msghdr msg_hdr;
  unsigned int msg_len;
};
static int
sendmmsg(int fd, struct mmsghdr* msgvec, unsigned int vlen, int flags)
{
  unsigned int sent = 0;
  for (; sent < vlen; sent++)
  {
    const ssize_t ret = ::sendmsg(fd, &msgvec[sent].msg_hdr, flags);
    if (ret < 0)
      return sent ? static_cast<int>(sent) : -1;
    msgvec[sent].msg_len = static_cast<unsigned int>(ret);
  }
  return static_cast<int>(sent);
}
static int
recvmmsg(int fd, struct mmsghdr* msgvec, unsigned int vlen, int flags, timespec*)
{
  unsigned int recvd = 0;
  for (; recvd < vlen; recvd++)
  {
    int recv_flags = flags;
    if (recvd > 0)
      recv_flags = static_cast<int>(
          static_cast<unsigned int>(recv_flags) | static_cast<unsigned int>(MSG_DONTWAIT));
    const ssize_t ret = ::recvmsg(fd, &msgvec[recvd].msg_hdr, recv_flags);
    if (ret < 0)
      return recvd ? static_cast<int>(recvd) : -1;
    msgvec[recvd].msg_len = static_cast<unsigned int>(ret);
  }
  return static_cast<int>(recvd);
}
#endif  // __APPLE__

namespace llarp::uv
{
  static auto logcat = log::Cat("libuv");

  std::shared_ptr<uvw::Loop>
  Loop::MaybeGetUVWLoop()
  {
    return m_Impl;
  }

  class TCPConnectionImpl : public TCPConnection
  {
    ::uv_tcp_t* m_Handle{nullptr};
    std::shared_ptr<TCPConnectionImpl> m_Self;
    SockAddr m_LocalAddr{}, m_RemoteAddr{};
    std::deque<RecvResult> m_RecvQueue;
    std::coroutine_handle<> m_RecvWaiter{};
    std::vector<std::coroutine_handle<>> m_CloseWaiters;
    bool m_Closing{false};
    bool m_Closed{false};

    void
    PushRecv(RecvResult res)
    {
      m_RecvQueue.push_back(std::move(res));
      if (auto h = std::exchange(m_RecvWaiter, std::coroutine_handle<>{}))
        h.resume();
    }

    static void
    OnClose(uv_handle_t* handle)
    {
      auto* raw = static_cast<TCPConnectionImpl*>(handle->data);
      std::shared_ptr<TCPConnectionImpl> self;
      if (raw)
      {
        self = std::move(raw->m_Self);
        raw->m_Handle = nullptr;
        raw->m_Closed = true;
      }
      delete reinterpret_cast<uv_tcp_t*>(handle);
      if (self)
      {
        if (auto h = std::exchange(self->m_RecvWaiter, std::coroutine_handle<>{}))
          h.resume();
        self->Untrack();
        auto waiters = std::move(self->m_CloseWaiters);
        self->m_CloseWaiters.clear();
        for (auto h : waiters)
        {
          if (h)
            h.resume();
        }
      }
    }

    static void
    OnSent(uv_write_t* req, int status)
    {
      auto* r = static_cast<SendRequest*>(req->data);
      if (status)
        log::warning(logcat, "TCPConnection::Send() write failed: {}", uv_strerror(status));
      if (r)
        r->Completion(status);
    }

    static void
    ReadAlloc(uv_handle_t*, size_t suggested_size, uv_buf_t* buf)
    {
      buf->base = new char[suggested_size];
      buf->len = suggested_size;
    }

    static void
    OnRead(uv_stream_t* handle, ssize_t nread, const uv_buf_t* buf)
    {
      const std::unique_ptr<char[]> ptr{buf->base};
      auto* raw = static_cast<TCPConnectionImpl*>(handle->data);
      if (!raw || raw->m_Closing)
        return;
      auto self = std::static_pointer_cast<TCPConnectionImpl>(raw->shared_from_this());

      if (nread == UV_EOF)
      {
        self->BeginClose();
        return;
      }
      if (nread < 0)
      {
        self->PushRecv(
            {std::nullopt, std::error_code{static_cast<int>(nread), std::generic_category()}});
        self->BeginClose();
        return;
      }
      if (nread == 0)
        return;
      const auto sz = static_cast<size_t>(nread);
      self->PushRecv(
          {OwnedBuffer{reinterpret_cast<const byte_t*>(ptr.get()), sz}, std::error_code{}});
    }

   public:
    friend TCPConnectionPoolImpl;
    friend TCPAcceptorImpl;
    TCPConnectionImpl(uv_loop_t* loop, TCPConnectionPool& pool) : TCPConnection{pool}
    {
      auto handle = std::make_unique<uv_tcp_t>();
      if (auto ret = ::uv_tcp_init(loop, handle.get()); ret < 0)
        throw std::runtime_error{fmt::format("uv_tcp_init(): {}", uv_strerror(ret))};
      m_Handle = handle.release();
      m_Handle->data = this;
    }

    ~TCPConnectionImpl() override
    {
      if (m_Handle && !m_Closing)
      {
        m_Closing = true;
        m_Handle->data = nullptr;
        auto* h = m_Handle;
        m_Handle = nullptr;
        ::uv_close(reinterpret_cast<uv_handle_t*>(h), [](uv_handle_t* handle) {
          delete reinterpret_cast<uv_tcp_t*>(handle);
        });
      }
    }

    SockAddr
    LocalAddr() const override
    {
      return m_LocalAddr;
    }

    SockAddr
    RemoteAddr() const override
    {
      return m_RemoteAddr;
    }

    void
    BeginClose()
    {
      if (m_Closed || !m_Handle)
      {
        m_Closing = true;
        m_Closed = true;
        return;
      }
      if (not m_Closing)
      {
        m_Closing = true;
        m_Self = std::static_pointer_cast<TCPConnectionImpl>(shared_from_this());
        if (auto h = std::exchange(m_RecvWaiter, std::coroutine_handle<>{}))
          h.resume();
        ::uv_close(reinterpret_cast<uv_handle_t*>(m_Handle), &OnClose);
      }
    }

    runtime::Task<void>
    Close() override
    {
      auto self = shared_from_this();
      BeginClose();
      if (not m_Closed)
      {
        struct CloseAwaiter
        {
          TCPConnectionImpl* conn;

          bool
          await_ready() const noexcept
          {
            return conn->m_Closed;
          }

          void
          await_suspend(std::coroutine_handle<> h)
          {
            conn->m_CloseWaiters.push_back(h);
          }

          void
          await_resume() const noexcept
          {}
        };

        co_await CloseAwaiter{.conn = this};
      }
    }

    int
    Bind(SockAddr laddr) override
    {
      if (m_Closing || !m_Handle)
        return UV_EBADF;
      if (auto err = ::uv_tcp_bind(m_Handle, laddr.operator const sockaddr*(), 0); err != 0)
        return err;

      m_LocalAddr = laddr;
      return 0;
    }

    bool
    Start() override
    {
      if (m_Closing || !m_Handle)
        return false;
      if (auto err = ::uv_read_start(reinterpret_cast<uv_stream_t*>(m_Handle), &ReadAlloc, &OnRead);
          err != 0)
      {
        log::error(logcat, "TCPConnection::Start() uv_read_start(): {}", uv_strerror(err));
        return false;
      }
      return true;
    }

    runtime::AsyncGenerator<RecvResult>
    RecvAll() override
    {
      auto self = shared_from_this();
      while (true)
      {
        while (m_RecvQueue.empty() and not m_Closing)
        {
          struct RecvAwaiter
          {
            TCPConnectionImpl* conn;

            bool
            await_ready() const noexcept
            {
              return not conn->m_RecvQueue.empty() or conn->m_Closing;
            }

            void
            await_suspend(std::coroutine_handle<> h) noexcept
            {
              conn->m_RecvWaiter = h;
            }

            void
            await_resume() const noexcept
            {}
          };

          struct WaiterGuard
          {
            std::coroutine_handle<>& slot;
            ~WaiterGuard()
            {
              slot = {};
            }
          } guard{m_RecvWaiter};

          co_await RecvAwaiter{.conn = this};
        }
        if (m_RecvQueue.empty())
          co_return;
        auto res = std::move(m_RecvQueue.front());
        m_RecvQueue.pop_front();
        co_yield std::move(res);
      }
    }

    runtime::Task<std::error_code>
    Send(std::span<const byte_t> buffer) override
    {
      auto self = shared_from_this();
      if (m_Closing || !m_Handle)
        co_return std::error_code{UV_EBADF, std::generic_category()};

      struct SendAwaiter
      {
        TCPConnectionImpl* conn;
        SendRequest req;

        bool
        await_ready() const noexcept
        {
          return false;
        }

        bool
        await_suspend(std::coroutine_handle<> h)
        {
          req.handle = h;
          req.req.data = &req;
          ::uv_buf_t buf = uv_buf_init(req.ptr(), req.size());
          if (auto ret = ::uv_write(
                  &req.req, reinterpret_cast<uv_stream_t*>(conn->m_Handle), &buf, 1, &OnSent);
              ret < 0)
          {
            req.status = ret;
            req.handle = {};
            return false;
          }
          return true;
        }

        std::error_code
        await_resume() const noexcept
        {
          return std::error_code{req.status, std::generic_category()};
        }
      };

      co_return co_await SendAwaiter{.conn = this, .req = SendRequest{buffer}};
    }

   private:
    struct SendRequest
    {
      std::span<const byte_t> buffer;
      uv_write_t req{};
      std::coroutine_handle<> handle{};
      int status{0};

      explicit SendRequest(std::span<const byte_t> b) : buffer{b}
      {}

      char*
      ptr() const noexcept
      {
        return reinterpret_cast<char*>(const_cast<byte_t*>(buffer.data()));
      }

      constexpr size_t
      size() const noexcept
      {
        return buffer.size();
      }

      void
      Completion(int st)
      {
        status = st;
        if (auto h = std::exchange(handle, std::coroutine_handle<>{}))
          h.resume();
      }
    };
  };

  class TCPAcceptorImpl : public TCPAcceptor
  {
    uv_tcp_t* m_Handle{nullptr};
    std::shared_ptr<TCPAcceptorImpl> m_Self;
    std::deque<AcceptResult> m_AcceptQueue;
    std::coroutine_handle<> m_AcceptWaiter{};
    std::optional<SockAddr> m_LocalAddr;
    bool m_Closing{false};

    void
    PushAccept(AcceptResult res)
    {
      m_AcceptQueue.push_back(std::move(res));
      if (auto h = std::exchange(m_AcceptWaiter, std::coroutine_handle<>{}))
        h.resume();
    }

    static void
    OnNewConn(uv_stream_t* handle, int status)
    {
      auto* raw = static_cast<TCPAcceptorImpl*>(handle->data);
      if (!raw || raw->m_Closing)
        return;
      auto self = std::static_pointer_cast<TCPAcceptorImpl>(raw->shared_from_this());
      if (status)
      {
        self->PushAccept({nullptr, std::error_code{status, std::generic_category()}});
        return;
      }
      auto conn = std::static_pointer_cast<TCPConnectionImpl>(self->MakeConn());
      if (auto err = ::uv_accept(handle, reinterpret_cast<uv_stream_t*>(conn->m_Handle)); err != 0)
      {
        log::error(logcat, "TCPAcceptor: uv_accept(): {}", uv_strerror(err));
        conn->BeginClose();
        self->PushAccept({nullptr, std::error_code{err, std::generic_category()}});
        return;
      }
      self->PushAccept({std::move(conn), std::error_code{}});
    }

    static void
    OnClose(uv_handle_t* h)
    {
      auto* raw = static_cast<TCPAcceptorImpl*>(h->data);
      std::shared_ptr<TCPAcceptorImpl> self;
      if (raw)
      {
        self = std::move(raw->m_Self);
        raw->m_Handle = nullptr;
      }
      delete reinterpret_cast<uv_tcp_t*>(h);
      if (self)
      {
        self->PushAccept({nullptr, std::error_code{ESHUTDOWN, std::generic_category()}});
        self->Untrack();
      }
    }

   public:
    TCPAcceptorImpl(Loop& loop, TCPConnectionPool& pool) : TCPAcceptor{pool}
    {
      auto handle = std::make_unique<uv_tcp_t>();
      if (auto err = ::uv_tcp_init(loop.m_Impl->raw(), handle.get()); err != 0)
        throw std::runtime_error{fmt::format("TCPAcceptor() uv_tcp_init(): {}", uv_strerror(err))};
      m_Handle = handle.release();
      m_Handle->data = this;
    }

    ~TCPAcceptorImpl() override
    {
      if (m_Handle && !m_Closing)
      {
        m_Closing = true;
        m_Handle->data = nullptr;
        auto* h = m_Handle;
        m_Handle = nullptr;
        ::uv_close(reinterpret_cast<uv_handle_t*>(h), [](uv_handle_t* handle) {
          delete reinterpret_cast<uv_tcp_t*>(handle);
        });
      }
    }

    bool
    Bind(SockAddr addr) override
    {
      if (m_Closing || !m_Handle)
        return false;
      if (auto err = ::uv_tcp_bind(m_Handle, addr.operator const sockaddr*(), 0); err != 0)
      {
        log::error(logcat, "TCPAcceptor::Bind() uv_tcp_bind() failed: {}", uv_strerror(err));
        return false;
      }

      if (auto err = ::uv_listen(reinterpret_cast<uv_stream_t*>(m_Handle), 5, &OnNewConn); err != 0)
      {
        log::error(logcat, "TCPAcceptor::Bind() uv_listen() failed: {}", uv_strerror(err));
        return false;
      }

      m_LocalAddr = addr;
      return true;
    }

    runtime::Task<AcceptResult>
    Accept() override
    {
      auto self = shared_from_this();
      if (m_AcceptQueue.empty() and not m_Closing)
      {
        struct AcceptAwaiter
        {
          TCPAcceptorImpl* acceptor;

          bool
          await_ready() const noexcept
          {
            return not acceptor->m_AcceptQueue.empty() or acceptor->m_Closing;
          }

          void
          await_suspend(std::coroutine_handle<> h) noexcept
          {
            acceptor->m_AcceptWaiter = h;
          }

          void
          await_resume() const noexcept
          {}
        };

        co_await AcceptAwaiter{.acceptor = this};
      }
      if (m_AcceptQueue.empty())
        co_return AcceptResult{nullptr, std::error_code{ESHUTDOWN, std::generic_category()}};
      auto res = std::move(m_AcceptQueue.front());
      m_AcceptQueue.pop_front();
      co_return res;
    }

    std::optional<SockAddr>
    LocalAddr() const override
    {
      return m_LocalAddr;
    }

    void
    Close() override
    {
      if (m_Closing || !m_Handle)
        return;
      m_Closing = true;
      m_Self = std::static_pointer_cast<TCPAcceptorImpl>(shared_from_this());
      ::uv_close(reinterpret_cast<uv_handle_t*>(m_Handle), &OnClose);
    }
  };

  class TCPConnectionPoolImpl : public TCPConnectionPool
  {
    Loop& m_Loop;

    struct ConnectContext
    {
      std::shared_ptr<TCPConnectionImpl> conn;
      uv_connect_t req{};
      std::coroutine_handle<> handle{};
      int status{0};

      explicit ConnectContext(std::shared_ptr<TCPConnectionImpl> c) : conn{std::move(c)}
      {}
    };

    static void
    OnConnectResult(uv_connect_t* req, int status)
    {
      auto* ctx = static_cast<ConnectContext*>(req->data);
      if (not ctx)
        return;
      ctx->status = status;
      if (auto h = std::exchange(ctx->handle, std::coroutine_handle<>{}))
        h.resume();
    }

   public:
    friend TCPAcceptorImpl;

    explicit TCPConnectionPoolImpl(Loop& loop) : m_Loop{loop}
    {}

    ~TCPConnectionPoolImpl() override = default;

    runtime::Task<ConnectResult>
    Connect(SockAddr remote_addr, std::optional<SockAddr> local_addr) override
    {
      auto conn_ptr = std::static_pointer_cast<TCPConnectionImpl>(MakeConnection(local_addr));
      if (not conn_ptr)
      {
        int err = errno;
        errno = 0;
        co_return ConnectResult{nullptr, std::error_code{err, std::generic_category()}};
      }

      conn_ptr->m_RemoteAddr = remote_addr;

      struct ConnectAwaiter
      {
        ConnectContext ctx;
        SockAddr remote;

        bool
        await_ready() const noexcept
        {
          return false;
        }

        bool
        await_suspend(std::coroutine_handle<> h)
        {
          ctx.handle = h;
          ctx.req.data = &ctx;
          if (auto ret = ::uv_tcp_connect(
                  &ctx.req,
                  ctx.conn->m_Handle,
                  remote.operator const sockaddr*(),
                  &OnConnectResult);
              ret < 0)
          {
            ctx.status = ret;
            ctx.handle = {};
            return false;
          }
          return true;
        }

        ConnectResult
        await_resume()
        {
          return {std::move(ctx.conn), std::error_code{ctx.status, std::generic_category()}};
        }
      };

      co_return co_await ConnectAwaiter{
          .ctx = ConnectContext{std::move(conn_ptr)}, .remote = remote_addr};
    }

    std::shared_ptr<TCPConnection>
    MakeConnection(std::optional<SockAddr> local) override
    {
      auto conn = std::make_shared<TCPConnectionImpl>(m_Loop.m_Impl->raw(), *this);
      if (local)
      {
        if (auto err = conn->Bind(*local); err < 0)
        {
          log::error(logcat, "TCPConnection::Bind() failed: {}", uv_strerror(err));
          conn->BeginClose();
          errno = err;
          return nullptr;
        }
      }
      return std::static_pointer_cast<TCPConnection>(conn);
    }

    std::shared_ptr<TCPAcceptor>
    CreateAcceptor() override
    {
      auto acceptor = std::make_shared<TCPAcceptorImpl>(m_Loop, *this);
      return std::static_pointer_cast<TCPAcceptor>(acceptor);
    }

    void
    CloseAll() override
    {
      std::vector<std::shared_ptr<TCPConnection>> conns;
      conns.reserve(m_Connections.size());
      for (const auto& [addr, conn] : m_Connections)
      {
        conns.push_back(conn);
      }
      for (const auto& conn : conns)
      {
        std::static_pointer_cast<TCPConnectionImpl>(conn)->BeginClose();
      }
    }
  };

  class UVWakeup final : public EventLoopWakeup, public std::enable_shared_from_this<UVWakeup>
  {
    struct Waiter
    {
      std::coroutine_handle<> handle{};
      bool ok = false;
    };

    static constexpr uint32_t ClosingBit = 1u << 31u;

    Loop& m_Loop;
    util::AtomicSharedPtr<uvw::AsyncHandle> async;
    std::atomic<uint32_t> m_SendState{0};
    std::atomic<bool> m_Stopped{false};
    std::atomic<bool> m_Pending{false};
    std::atomic<Waiter*> m_Waiter{nullptr};

    void
    send_async()
    {
      uint32_t state = m_SendState.load(std::memory_order_acquire);
      while ((state & ClosingBit) == 0)
      {
        if (m_SendState.compare_exchange_weak(
                state, state + 1, std::memory_order_acq_rel, std::memory_order_acquire))
        {
          if (auto h = async.load(std::memory_order_acquire))
            h->send();
          m_SendState.fetch_sub(1, std::memory_order_release);
          return;
        }
      }
    }

    void
    close_async_on_loop()
    {
      m_SendState.fetch_or(ClosingBit, std::memory_order_acq_rel);
      while ((m_SendState.load(std::memory_order_acquire) & ~ClosingBit) != 0)
        std::this_thread::yield();
      if (auto h = async.exchange(nullptr, std::memory_order_acq_rel))
      {
        h->clear();
        if (not h->closing())
          h->close();
      }
    }

    void
    OnAsync()
    {
      if (m_Stopped.load(std::memory_order_seq_cst))
      {
        if (auto* w = m_Waiter.exchange(nullptr, std::memory_order_seq_cst))
        {
          w->ok = false;
          w->handle.resume();
        }
        close_async_on_loop();
        return;
      }
      m_Loop.mark_io_cycle();
      if (auto* w = m_Waiter.exchange(nullptr, std::memory_order_seq_cst))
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

   public:
    UVWakeup(Loop& loop, uvw::Loop& uvloop)
        : m_Loop{loop}, async{uvloop.resource<uvw::AsyncHandle>()}
    {}

    void
    init()
    {
      auto handle = async.load(std::memory_order_acquire);
      if (not handle)
        return;
      std::weak_ptr<UVWakeup> weak = weak_from_this();
      handle->on<uvw::AsyncEvent>([weak](auto&, auto&) {
        if (auto self = weak.lock())
          self->OnAsync();
      });
      handle->on<uvw::CloseEvent>([weak](auto&, auto&) {
        if (auto self = weak.lock())
        {
          self->m_Stopped.store(true, std::memory_order_seq_cst);
          self->async.store(nullptr, std::memory_order_release);
          if (auto* w = self->m_Waiter.exchange(nullptr, std::memory_order_seq_cst))
          {
            w->ok = false;
            w->handle.resume();
          }
        }
      });
    }

    void
    Trigger() override
    {
      if (m_Stopped.load(std::memory_order_seq_cst))
        return;
      send_async();
    }

    void
    Stop() override
    {
      if (m_Stopped.exchange(true, std::memory_order_seq_cst))
        return;
      if (m_Loop.inEventLoop())
      {
        if (auto* w = m_Waiter.exchange(nullptr, std::memory_order_seq_cst))
        {
          w->ok = false;
          w->handle.resume();
        }
        close_async_on_loop();
      }
      else
      {
        send_async();
      }
    }

    runtime::Task<bool>
    Wait() override
    {
      if (m_Stopped.load(std::memory_order_seq_cst))
        co_return false;
      if (m_Loop.inEventLoop() and m_Pending.exchange(false, std::memory_order_acq_rel))
        co_return true;

      struct Awaiter
      {
        UVWakeup& self;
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
          self.m_Waiter.store(&waiter, std::memory_order_seq_cst);
          if (self.m_Stopped.load(std::memory_order_seq_cst))
          {
            if (self.m_Waiter.exchange(nullptr, std::memory_order_seq_cst) == &waiter)
            {
              waiter.ok = false;
              return false;
            }
          }
          else if (
              self.m_Loop.inEventLoop()
              and self.m_Pending.exchange(false, std::memory_order_acq_rel))
          {
            if (self.m_Waiter.exchange(nullptr, std::memory_order_seq_cst) == &waiter)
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

      co_return co_await Awaiter{.self = *this, .waiter = {}};
    }

    ~UVWakeup() override
    {
      m_Stopped.store(true, std::memory_order_seq_cst);
      if (auto* w = m_Waiter.exchange(nullptr, std::memory_order_seq_cst))
      {
        w->ok = false;
        w->handle.resume();
      }
      if (auto h = async.exchange(nullptr, std::memory_order_acq_rel))
      {
        h->clear();
        if (not h->closing())
          h->close();
      }
    }
  };

  class UVRepeater final : public EventLoopRepeater
  {
    struct Waiter
    {
      std::coroutine_handle<> handle{};
      bool ok = false;
    };

    Loop& m_Loop;
    std::shared_ptr<uvw::TimerHandle> timer;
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
    UVRepeater(Loop& loop, uvw::Loop& uvloop)
        : m_Loop{loop}, timer{uvloop.resource<uvw::TimerHandle>()}
    {
      if (timer)
      {
        timer->on<uvw::TimerEvent>([this](auto&, auto&) {
          if (m_Stopped)
          {
            ResumeWaiter(false);
            return;
          }
          m_Loop.mark_io_cycle();
          if (m_Waiter)
          {
            m_Pending = false;
            ResumeWaiter(true);
          }
          else
          {
            m_Pending = true;
          }
        });
        timer->on<uvw::CloseEvent>([this](auto&, auto&) {
          m_Stopped = true;
          timer.reset();
          ResumeWaiter(false);
        });
      }
    }

    void
    start(llarp_time_t every) override
    {
      if (!timer || m_Stopped)
        return;
      timer->start(every, every);
    }

    runtime::Task<bool>
    Wait() override
    {
      if (m_Stopped)
        co_return false;
      if (std::exchange(m_Pending, false))
        co_return true;

      struct Awaiter
      {
        UVRepeater& self;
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
          self.m_Waiter = &waiter;
        }

        bool
        await_resume() const noexcept
        {
          return waiter.ok;
        }
      };

      co_return co_await Awaiter{.self = *this, .waiter = {}};
    }

    void
    stop() override
    {
      if (m_Stopped)
        return;
      m_Stopped = true;
      if (timer)
      {
        auto h = std::move(timer);
        h->clear();
        if (not h->closing())
        {
          h->stop();
          h->close();
        }
      }
      ResumeWaiter(false);
    }

    ~UVRepeater() override
    {
      stop();
    }
  };

  class UVTicker final : public EventLoopTicker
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
    UVTicker() = default;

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
        UVTicker& self;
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
          self.m_Waiter = &waiter;
        }

        bool
        await_resume() const noexcept
        {
          return waiter.ok;
        }
      };

      co_return co_await Awaiter{.self = *this, .waiter = {}};
    }

    void
    stop() override
    {
      if (m_Stopped)
        return;
      m_Stopped = true;
      ResumeWaiter(false);
    }

    ~UVTicker() override
    {
      stop();
    }
  };

  struct UDPHandle final : llarp::UDPHandle, std::enable_shared_from_this<UDPHandle>
  {
    explicit UDPHandle(Loop&);

    void
    init();

    bool
    listen(const SockAddr& addr) override;

    bool
    set_direct_recv_callback(DirectRecvCallback_t cb) override
    {
      m_DirectRecv = std::move(cb);
      return static_cast<bool>(m_DirectRecv);
    }

    runtime::Task<bool>
    send(const SockAddr& dest, std::span<const byte_t> buf) override
    {
      return SendAsync(dest, OwnedBuffer{buf.data(), buf.size()});
    }

    runtime::Task<std::vector<UDPPacket>>
    recv() override
    {
      std::vector<UDPPacket> batch;
      while (auto maybe = m_Gather.tryPopFront())
        batch.emplace_back(std::move(*maybe));
      if (not batch.empty())
      {
        m_Loop.mark_io_cycle();
        co_return batch;
      }
      if (m_Closed.load(std::memory_order_acquire))
        co_return batch;

      struct RecvAwaiter
      {
        UDPHandle& self;
        RecvWaiter waiter;

        bool
        await_ready() const noexcept
        {
          return false;
        }

        bool
        await_suspend(std::coroutine_handle<> h) noexcept
        {
          waiter.handle = h;
          self.m_RecvWaiter.store(&waiter, std::memory_order_release);
          if (not self.m_Gather.empty() or self.m_Closed.load(std::memory_order_acquire))
          {
            if (self.m_RecvWaiter.exchange(nullptr, std::memory_order_acq_rel) == &waiter)
            {
              while (auto maybe = self.m_Gather.tryPopFront())
                waiter.packets.emplace_back(std::move(*maybe));
              return false;
            }
          }
          return true;
        }

        std::vector<UDPPacket>
        await_resume() noexcept
        {
          return std::move(waiter.packets);
        }
      };

      auto packets = co_await RecvAwaiter{.self = *this, .waiter = {}};
      if (not packets.empty())
        m_Loop.mark_io_cycle();
      co_return packets;
    }

    std::optional<SockAddr>
    LocalAddr() const override
    {
      if (file_descriptor() == std::nullopt)
        return std::nullopt;
      return m_LocalAddr;
    }

    std::optional<int>
    file_descriptor() const override
    {
      const int fd = m_FD.load(std::memory_order_acquire);
      if (fd >= 0)
        return fd;
      return std::nullopt;
    }

    void
    close() override;

    ~UDPHandle() override;

   private:
    struct RecvWaiter
    {
      std::coroutine_handle<> handle{};
      std::vector<UDPPacket> packets;
    };

    // (remote_addr, data)
    using Event_t = std::pair<SockAddr, OwnedBuffer>;
    Loop& m_Loop;
    std::atomic<int> m_FD{-1};
    SockAddr m_LocalAddr{};

    std::vector<std::jthread> m_ReaderThreads;
    thread::Queue<UDPPacket> m_Gather;
    std::atomic<bool> m_Closed{false};
    std::atomic<RecvWaiter*> m_RecvWaiter{nullptr};

    std::vector<Event_t> m_SendQueue;
    std::shared_ptr<EventLoopWakeup> m_SendWakeup, m_RecvWakeup;
    DirectRecvCallback_t m_DirectRecv;

    runtime::Task<bool>
    SendAsync(SockAddr dest, OwnedBuffer buf)
    {
      auto self = shared_from_this();
      co_await m_Loop.schedule();
      if (self->m_Closed.load(std::memory_order_acquire))
        co_return false;
      self->m_SendQueue.emplace_back(std::make_pair(dest, std::move(buf)));
      if (self->m_SendWakeup)
        self->m_SendWakeup->Trigger();
      co_return true;
    }

    runtime::Task<void>
    RunSendLoop()
    {
      auto weak = weak_from_this();
      auto waker = m_SendWakeup;
      while (co_await waker->Wait())
      {
        auto self = weak.lock();
        if (not self)
          co_return;
        if (self->m_SendQueue.empty())
          continue;
        std::vector<::mmsghdr> msgs{};
        std::vector<::iovec> send_vecs;
        send_vecs.resize(self->m_SendQueue.size());
        size_t idx{};
        const int send_flags{MSG_DONTWAIT | MSG_NOSIGNAL};
        for (auto& [addr, pkt] : self->m_SendQueue)
        {
          auto& msg = msgs.emplace_back();
          auto& hdr = msg.msg_hdr;
          hdr.msg_name =
              const_cast<void*>(reinterpret_cast<const void*>(addr.operator const sockaddr*()));
          hdr.msg_namelen = addr.sockaddr_len();
          hdr.msg_control = nullptr;
          hdr.msg_controllen = 0;
          hdr.msg_flags = send_flags;

          ::iovec* start = &send_vecs[idx];

          auto& vec = send_vecs[idx];
          vec.iov_base = pkt.buf.get();
          vec.iov_len = pkt.sz;
          ++idx;

          hdr.msg_iov = start;
          hdr.msg_iovlen = 1;
        }
        log::debug(
            logcat,
            "UDPHandle sendmmsg(): send {} addrs {} vecs | sendq={}",
            msgs.size(),
            idx,
            self->m_SendQueue.size());

        size_t offset = 0;
        bool transient_backpressure = false;
        if (auto maybe_fd = self->file_descriptor())
        {
          while (offset < msgs.size())
          {
            const int ret =
                ::sendmmsg(*maybe_fd, msgs.data() + offset, msgs.size() - offset, send_flags);
            if (ret < 0)
            {
              const int err = errno;
              errno = 0;
              if (err == EINTR)
                continue;
              if (err == EAGAIN || err == EWOULDBLOCK || err == ENOBUFS)
              {
                transient_backpressure = true;
                log::warning(
                    logcat,
                    "UDPHandle sendmmsg() backpressure ({}), {} packets deferred",
                    strerror(err),
                    msgs.size() - offset);
                break;
              }
              log::error(logcat, "UDPHandle sendmmsg(): {}", strerror(err));
              // skip only the failing packet so remaining peers in batch still send
              ++offset;
              continue;
            }
            if (ret == 0)
              break;
            offset += static_cast<size_t>(ret);
          }
          log::debug(logcat, "sendmmsg(): sent {}/{}", offset, msgs.size());
        }
        else
          log::warning(logcat, "sendmmsg(): no file descriptor");

        if (transient_backpressure && offset < self->m_SendQueue.size())
        {
          static constexpr size_t MaxDeferredSendQueue = 4096;
          const size_t total = self->m_SendQueue.size();
          const size_t start =
              (total - offset > MaxDeferredSendQueue) ? (total - MaxDeferredSendQueue) : offset;
          std::vector<Event_t> remaining;
          remaining.reserve(total - start);
          for (size_t i = start; i < total; ++i)
            remaining.emplace_back(std::move(self->m_SendQueue[i]));
          self->m_SendQueue.swap(remaining);
          co_await self->m_Loop.sleep_on_loop(1ms);
          if (self->m_SendWakeup && !self->m_SendQueue.empty())
            self->m_SendWakeup->Trigger();
        }
        else
        {
          self->m_SendQueue.clear();
        }
      }
    }

    runtime::Task<void>
    RunRecvLoop()
    {
      auto weak = weak_from_this();
      auto waker = m_RecvWakeup;
      while (co_await waker->Wait())
      {
        auto self = weak.lock();
        if (not self)
          co_return;
        if (self->m_Closed.load(std::memory_order_acquire))
        {
          if (auto* w = self->m_RecvWaiter.exchange(nullptr, std::memory_order_acq_rel))
            w->handle.resume();
          co_return;
        }
        if (self->m_Gather.empty())
          continue;
        if (auto* w = self->m_RecvWaiter.exchange(nullptr, std::memory_order_acq_rel))
        {
          while (auto maybe = self->m_Gather.tryPopFront())
            w->packets.emplace_back(std::move(*maybe));
          w->handle.resume();
        }
      }
      if (auto self = weak.lock())
      {
        if (auto* w = self->m_RecvWaiter.exchange(nullptr, std::memory_order_acq_rel))
          w->handle.resume();
      }
    }

    void
    reset_handle(int num_threads)
    {
      if (num_threads <= 0)
        num_threads = std::thread::hardware_concurrency();

      close();
      m_Closed.store(false, std::memory_order_release);

      // create send flusher
      if (m_SendWakeup == nullptr)
      {
        m_SendWakeup = m_Loop.make_waker();
        m_Loop.spawn(RunSendLoop());
      }

      // create recv handler.
      if (m_RecvWakeup == nullptr)
      {
        m_RecvWakeup = m_Loop.make_waker();
        m_Loop.spawn(RunRecvLoop());
      }

      // spawn reader threads.
      m_Gather.enable();
      while (num_threads > 0)
      {
        num_threads--;

        m_ReaderThreads.emplace_back([this]() {
          util::SetThreadName("llarp-recvmsg");
          static constexpr size_t RecvBatchSize = 64;
          using Buffer_t = std::array<byte_t, 1500>;
          std::vector<Buffer_t> recv_buffers(RecvBatchSize);
          std::vector<::iovec> recv_vecs(RecvBatchSize);
          std::vector<sockaddr_storage> recv_addrs(RecvBatchSize);
          std::vector<::mmsghdr> msgs(RecvBatchSize);

          auto reset_slot = [&](size_t i) {
            recv_vecs[i].iov_base = recv_buffers[i].data();
            recv_vecs[i].iov_len = recv_buffers[i].size();
            auto& hdr = msgs[i].msg_hdr;
            hdr.msg_name = &recv_addrs[i];
            hdr.msg_namelen = sizeof(sockaddr_storage);
            hdr.msg_iov = &recv_vecs[i];
            hdr.msg_iovlen = 1;
            hdr.msg_control = nullptr;
            hdr.msg_controllen = 0;
            hdr.msg_flags = 0;
            msgs[i].msg_len = 0;
          };
          for (size_t i = 0; i < RecvBatchSize; ++i)
            reset_slot(i);

          size_t dirty_slots = 0;
          while (m_Gather.enabled())
          {
            auto maybe_fd = file_descriptor();
            if (not maybe_fd)
            {
              log::debug(logcat, "UDPHandle: no fd, sleeping");
              std::this_thread::sleep_for(100ms);
              continue;
            }

            for (size_t i = 0; i < dirty_slots; ++i)
              reset_slot(i);
            dirty_slots = 0;

            const int ret =
                ::recvmmsg(*maybe_fd, msgs.data(), RecvBatchSize, MSG_WAITFORONE, nullptr);
            if (ret < 0)
            {
              const int err = errno;
              errno = 0;
              if (err == EAGAIN or err == EWOULDBLOCK or err == EINTR)
                continue;
              if (not m_Gather.enabled())
                break;
              log::error(logcat, "UDPHandle recvmmsg(): {}", strerror(err));
              continue;
            }
            if (ret == 0)
              continue;

            dirty_slots = static_cast<size_t>(ret);
            if (m_DirectRecv)
            {
              DirectRecvBatch_t batch;
              batch.reserve(dirty_slots);
              for (size_t i = 0; i < dirty_slots; ++i)
              {
                const auto& hdr = msgs[i].msg_hdr;
                const auto len = msgs[i].msg_len;
                if (len == 0 or hdr.msg_namelen == 0 or hdr.msg_name == nullptr)
                  continue;
                SockAddr from{*reinterpret_cast<const sockaddr*>(hdr.msg_name)};
                std::vector<byte_t> pkt(len);
                std::copy_n(recv_buffers[i].data(), len, pkt.data());
                batch.emplace_back(std::move(from), std::move(pkt));
              }
              if (not batch.empty())
                m_DirectRecv(std::move(batch));
            }
            else
            {
              bool pushed_any = false;
              for (size_t i = 0; i < dirty_slots; ++i)
              {
                const auto& hdr = msgs[i].msg_hdr;
                const auto len = msgs[i].msg_len;
                if (len == 0 or hdr.msg_namelen == 0 or hdr.msg_name == nullptr)
                  continue;
                SockAddr from{*reinterpret_cast<const sockaddr*>(hdr.msg_name)};
                OwnedBuffer pkt{recv_buffers[i].data(), len};
                const auto result =
                    m_Gather.tryPushBack(UDPPacket{.from = from, .buf = std::move(pkt)});
                if (result == thread::QueueReturn::Success)
                {
                  pushed_any = true;
                }
                else if (result == thread::QueueReturn::QueueDisabled)
                {
                  log::debug(logcat, "UDPHandle m_Gather has been disabled");
                  break;
                }
                else
                {
                  log::warning(
                      logcat, "UDPHandle m_Gather full, dropping {}B packet from {}", len, from);
                  pushed_any = true;
                }
              }
              if (pushed_any)
                m_RecvWakeup->Trigger();
            }
          }
          log::info(logcat, "UDP worker ended");
        });
      }
    }
  };

  void
  run_disk_thread(void*);

  void
  run_worker_thread(void*);

  void
  Loop::FlushLogic()
  {
    log::trace(logcat, "Loop::FlushLogic() start");
    while (auto maybe = m_LogicCalls.tryPopFront())
    {
      if (*maybe)
        maybe->resume();
    }
    log::trace(logcat, "Loop::FlushLogic() end");
  }

  void
  Loop::io_cycle_complete()
  {
    std::erase_if(m_tickers, [](const auto& w) { return w.expired(); });
    for (auto& weak : m_tickers)
    {
      if (auto t = weak.lock())
        t->Tick();
    }
  }

  void
  Loop::tick_event_loop()
  {
    log::trace(logcat, "ticking event loop.");
    FlushLogic();
  }

  Loop::Loop(size_t queue_size, size_t worker_threads)
      : llarp::EventLoop{}
      , m_LogicCalls{queue_size}
      , m_DiskCalls{128}
      , m_WorkCalls{512 * worker_threads}
  {
    if (!(m_Impl = uvw::Loop::create()))
      throw std::runtime_error{"Failed to construct libuv loop"};

#ifdef LOKINET_DEBUG
    last_time = 0;
    loop_run_count = 0;
#endif

    ::signal(SIGPIPE, SIG_IGN);

    m_ConnectionPool = std::make_shared<TCPConnectionPoolImpl>(*this);

    m_Run.store(true);
    m_nextID.store(0);
    if (!(m_WakeUp = m_Impl->resource<uvw::AsyncHandle>()))
      throw std::runtime_error{"Failed to create libuv async"};
    m_WakeUp->on<uvw::AsyncEvent>([this](const auto&, auto&) { tick_event_loop(); });
    m_Check = m_Impl->resource<uvw::CheckHandle>();
    if (not m_Check)
      throw std::runtime_error{"Failed to create libuv check"};
    m_Check->on<uvw::CheckEvent>([this](const auto&, auto&) {
      if (std::exchange(m_IOCycleDirty, false))
        io_cycle_complete();
    });
    m_Check->start();
    m_DiskThread =
        std::make_unique<std::thread>([queue = &m_DiskCalls]() { run_disk_thread(queue); });

    while (worker_threads > 0)
    {
      m_WorkThreads.emplace_back([queue = &m_WorkCalls]() { run_worker_thread(queue); });
      worker_threads--;
    }
  }

  bool
  Loop::running() const
  {
    return m_Run.load();
  }

  void
  Loop::run()
  {
    log::trace(logcat, "Loop::run_loop()");
    m_EventLoopThreadID.store(std::this_thread::get_id(), std::memory_order_release);
    m_Impl->run();

    m_Run.store(false, std::memory_order_release);

    FlushLogic();

    close_tracked_handles();

    m_DiskCalls.disable();
    if (m_DiskThread and m_DiskThread->joinable())
      m_DiskThread->join();
    m_DiskThread.reset();
    m_WorkCalls.disable();
    for (auto& t : m_WorkThreads)
    {
      if (t.joinable())
        t.join();
    }
    m_WorkThreads.clear();

    FlushLogic();

    m_WakeupState.fetch_or(WakeupClosingBit, std::memory_order_acq_rel);
    while ((m_WakeupState.load(std::memory_order_acquire) & ~WakeupClosingBit) != 0)
      std::this_thread::yield();

    if (m_Impl)
    {
      m_Impl->walk([](auto&& handle) {
        if constexpr (!std::is_pointer_v<std::remove_reference_t<decltype(handle)>>)
        {
          if (not handle.closing())
            handle.close();
        }
      });
      while (m_Impl->alive())
        m_Impl->run<uvw::Loop::Mode::NOWAIT>();
      m_Check.reset();
      m_WakeUp.reset();
      m_Impl->close();
      m_Impl.reset();
    }
    log::info(logcat, "we have stopped");
  }

  void
  Loop::wakeup()
  {
    if (not m_Run.load(std::memory_order_acquire))
      return;
    uint32_t state = m_WakeupState.load(std::memory_order_acquire);
    while ((state & WakeupClosingBit) == 0)
    {
      if (m_WakeupState.compare_exchange_weak(
              state, state + 1, std::memory_order_acq_rel, std::memory_order_acquire))
      {
        if (m_WakeUp)
          m_WakeUp->send();
        m_WakeupState.fetch_sub(1, std::memory_order_release);
        return;
      }
    }
  }

  std::shared_ptr<llarp::UDPHandle>
  Loop::make_udp()
  {
    auto handle = std::make_shared<llarp::uv::UDPHandle>(*this);
    handle->init();
    return std::static_pointer_cast<llarp::UDPHandle>(std::move(handle));
  }

  runtime::Task<void>
  Loop::sleep(llarp_time_t delay_ms, runtime::Actor& resume_on)
  {
    co_await sleep_on_loop(delay_ms);
    co_await resume_on.schedule();
  }

  runtime::Task<void>
  Loop::sleep_on_loop(llarp_time_t delay_ms)
  {
    log::trace(logcat, "Loop::sleep()");
#ifdef TESTNET_SPEED
    delay_ms *= TESTNET_SPEED;
#endif

    if (not inEventLoop())
    {
      const auto target_time = time_now() + delay_ms;
      co_await schedule_soon();
      delay_ms = target_time - time_now();
      if (delay_ms <= 0ms)
        co_return;
    }

    if (not m_Run.load() || not m_Impl)
      co_return;

    struct SleepAwaiter
    {
      Loop& self;
      uvw::Loop& loop;
      llarp_time_t delay;

      bool
      await_ready() const noexcept
      {
        return false;
      }

      void
      await_suspend(std::coroutine_handle<> h) const
      {
        auto state = std::make_shared<std::coroutine_handle<>>(h);
        auto timer = loop.resource<uvw::TimerHandle>();
        timer->on<uvw::TimerEvent>([state, &self = self](const auto&, auto& t) {
          self.mark_io_cycle();
          t.stop();
          if (not t.closing())
            t.close();
          if (auto handle = std::exchange(*state, std::coroutine_handle<>{}))
            handle.resume();
        });
        timer->on<uvw::CloseEvent>([state](const auto&, auto&) {
          if (auto handle = std::exchange(*state, std::coroutine_handle<>{}))
            handle.resume();
        });
        timer->start(delay, 0ms);
      }

      void
      await_resume() const noexcept
      {}
    };

    co_await SleepAwaiter{.self = *this, .loop = *m_Impl, .delay = delay_ms};
  }

  Loop::~Loop()
  {
    // Threads are started in the constructor. run() and stop() join them, but a
    // failure before either of those still has to join or ~thread calls terminate.
    m_WorkCalls.disable();
    for (auto& t : m_WorkThreads)
    {
      if (t.joinable())
        t.join();
    }
    m_WorkThreads.clear();
    while (auto maybe = m_WorkCalls.tryPopFront())
    {
      if (*maybe)
        maybe->resume();
    }

    m_DiskCalls.disable();
    if (m_DiskThread and m_DiskThread->joinable())
      m_DiskThread->join();
    m_DiskThread.reset();
    while (auto maybe = m_DiskCalls.tryPopFront())
    {
      if (*maybe)
        maybe->resume();
    }

    m_Run.store(false);

    m_LogicCalls.disable();
    FlushLogic();

    if (m_Impl)
    {
      close_tracked_handles();

      m_Impl->walk([](auto&& handle) {
        if constexpr (!std::is_pointer_v<std::remove_reference_t<decltype(handle)>>)
        {
          if (not handle.closing())
            handle.close();
        }
      });
      while (m_Impl->alive())
        m_Impl->run<uvw::Loop::Mode::NOWAIT>();
      m_Check.reset();
      m_WakeUp.reset();
      m_Impl->close();
      m_Impl.reset();
    }
  }

  void
  Loop::track_udp(std::weak_ptr<llarp::UDPHandle> udp)
  {
    m_UDPHandles.emplace_back(std::move(udp));
  }

  void
  Loop::close_tracked_handles()
  {
    for (auto& weak : m_UDPHandles)
    {
      if (auto udp = weak.lock())
        udp->close();
    }
    m_UDPHandles.clear();
    for (auto& weak : m_Pollers)
    {
      if (auto p = weak.lock())
        p->close();
    }
    m_Pollers.clear();
    for (auto& weak : m_tickers)
    {
      if (auto t = weak.lock())
        t->stop();
    }
    m_tickers.clear();
  }

  void
  Loop::stop()
  {
    if (!m_Run)
      return;

    if (not inEventLoop())
    {
      spawn([](Loop& self) -> runtime::Task<void> {
        co_await self.schedule_soon();
        self.stop();
      }(*this));
      return;
    }

    log::info(logcat, "stopping event loop");
    close_tracked_handles();

    m_Impl->walk([](auto&& handle) {
      if constexpr (!std::is_pointer_v<std::remove_reference_t<decltype(handle)>>)
      {
        if (not handle.closing())
          handle.close();
      }
    });

    log::debug(logcat, "Closed all handles, stopping the loop");
    m_Impl->stop();

    m_WorkCalls.disable();

    for (auto& t : m_WorkThreads)
    {
      if (t.joinable())
        t.join();
    }
    m_WorkThreads.clear();

    if (m_DiskThread)
    {
      m_DiskCalls.disable();
      if (m_DiskThread->joinable())
        m_DiskThread->join();
      m_DiskThread.reset();
    }

    m_Run.store(false);
  }

  std::shared_ptr<EventLoopTicker>
  Loop::make_ticker()
  {
    auto ticker = std::make_shared<UVTicker>();
    m_tickers.emplace_back(ticker);
    return ticker;
  }

  runtime::AsyncGenerator<net::IPPacket>
  Loop::add_network_interface(std::shared_ptr<llarp::vpn::NetworkInterface> netif)
  {
    if (not netif)
      co_return;
    auto poller = add_poller(netif->PollFD());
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

  runtime::Task<void>
  Loop::schedule_soon()
  {
    struct SoonAwaiter
    {
      Loop& self;

      bool
      await_ready() const noexcept
      {
        return not self.m_Run.load(std::memory_order_acquire);
      }

      bool
      await_suspend(std::coroutine_handle<> h) const
      {
        if (self.m_EventLoopThreadID.load(std::memory_order_acquire) == std::thread::id{})
        {
          if (self.m_LogicCalls.tryPushBack(std::move(h)) != thread::QueueReturn::Success)
            return false;
          self.wakeup();
          return true;
        }

        if (self.inEventLoop() and self.m_LogicCalls.full())
        {
          self.FlushLogic();
        }
        if (self.m_LogicCalls.tryPushBack(std::move(h)) != thread::QueueReturn::Success)
          return false;
        self.wakeup();
        return true;
      }

      void
      await_resume() const noexcept
      {}
    };

    co_await SoonAwaiter{.self = *this};
  }

  llarp::uv::UDPHandle::UDPHandle(Loop& loop) : llarp::UDPHandle{}, m_Loop{loop}, m_Gather{2048}
  {}

  void
  llarp::uv::UDPHandle::init()
  {
    m_Loop.track_udp(weak_from_this());
    reset_handle(1);
  }

  bool
  UDPHandle::listen(const SockAddr& addr)
  {
    int fd = ::socket(addr.Family(), SOCK_DGRAM, IPPROTO_UDP);
    if (fd < 0)
      return false;

    if (m_RecvBufferSize > 0)
    {
      const int rcvbuf = m_RecvBufferSize;
      if (::setsockopt(fd, SOL_SOCKET, SO_RCVBUF, &rcvbuf, sizeof(rcvbuf)) == -1)
      {
        log::warning(
            logcat,
            "UDPHandle failed to set SO_RCVBUF={} on {}: {}",
            m_RecvBufferSize,
            addr,
            strerror(errno));
      }
      else
      {
        int actual = 0;
        socklen_t len = sizeof(actual);
        if (::getsockopt(fd, SOL_SOCKET, SO_RCVBUF, &actual, &len) == 0)
        {
          if (actual < m_RecvBufferSize)
            log::warning(
                logcat,
                "UDPHandle SO_RCVBUF on {} clamped by OS: requested={} actual={}",
                addr,
                m_RecvBufferSize,
                actual);
          else
            log::debug(
                logcat,
                "UDPHandle SO_RCVBUF on {}: requested={} actual={}",
                addr,
                m_RecvBufferSize,
                actual);
        }
      }

      const int sndbuf = m_RecvBufferSize;
      if (::setsockopt(fd, SOL_SOCKET, SO_SNDBUF, &sndbuf, sizeof(sndbuf)) == -1)
      {
        log::warning(
            logcat,
            "UDPHandle failed to set SO_SNDBUF={} on {}: {}",
            m_RecvBufferSize,
            addr,
            strerror(errno));
      }
      else
      {
        int actual = 0;
        socklen_t len = sizeof(actual);
        if (::getsockopt(fd, SOL_SOCKET, SO_SNDBUF, &actual, &len) == 0)
        {
          if (actual < m_RecvBufferSize)
            log::warning(
                logcat,
                "UDPHandle SO_SNDBUF on {} clamped by OS: requested={} actual={}",
                addr,
                m_RecvBufferSize,
                actual);
          else
            log::debug(
                logcat,
                "UDPHandle SO_SNDBUF on {}: requested={} actual={}",
                addr,
                m_RecvBufferSize,
                actual);
        }
      }
    }

    if (::bind(fd, addr.operator const sockaddr*(), addr.sockaddr_len()) == -1)
    {
      ::close(fd);
      return false;
    }

    const timeval timeout{
        .tv_sec = 0,
        .tv_usec = static_cast<suseconds_t>(100) * 1000,
    };

    if (::setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &timeout, sizeof(timeout)) == -1)
    {
      ::close(fd);
      return false;
    }

    sockaddr_storage sas{};
    auto* sa = reinterpret_cast<sockaddr*>(&sas);
    socklen_t sa_len = sizeof(sas);
    if (::getsockname(fd, sa, &sa_len) != 0)
    {
      ::close(fd);
      return false;
    }

    m_LocalAddr = SockAddr{*sa};
    const int prev_fd = m_FD.exchange(fd, std::memory_order_acq_rel);
    if (prev_fd >= 0)
      ::close(prev_fd);
    return true;
  }

  void
  UDPHandle::close()
  {
    m_Closed.store(true, std::memory_order_release);
    // stop reading
    m_Gather.disable();
    log::debug(logcat, "UDPHandle close(): disable m_Gather");
    // interrupt any blocked recvmsg() calls without closing fd yet
    if (const int fd = m_FD.load(std::memory_order_acquire); fd >= 0)
      ::shutdown(fd, SHUT_RD);
    // join reader threads before closing fd to avoid fd reuse race
    size_t joined{};
    for (auto& th : m_ReaderThreads)
    {
      if (th.joinable())
      {
        joined++;
        log::debug(logcat, "UDPHandle close(): join {}/{}", joined, m_ReaderThreads.size());
        th.join();
      }
    }
    log::debug(logcat, "UDPHandle close(): joined {}/{} threads", joined, m_ReaderThreads.size());
    m_ReaderThreads.clear();
    log::debug(logcat, "UDPHandle close(): m_ReadThreads.clear() complete");
    if (const int fd = m_FD.exchange(-1, std::memory_order_acq_rel); fd >= 0)
      ::close(fd);
    if (m_RecvWakeup)
      m_RecvWakeup->Stop();
    if (m_SendWakeup)
      m_SendWakeup->Stop();
    if (auto* w = m_RecvWaiter.exchange(nullptr, std::memory_order_acq_rel))
      w->handle.resume();
    log::debug(logcat, "UDPHandle close(): m_FD closed");
  }

  UDPHandle::~UDPHandle()
  {
    close();
  }

  std::shared_ptr<llarp::EventLoopWakeup>
  Loop::make_waker()
  {
    auto waker = std::make_shared<UVWakeup>(*this, *m_Impl);
    waker->init();
    return std::static_pointer_cast<llarp::EventLoopWakeup>(std::move(waker));
  }

  std::shared_ptr<EventLoopRepeater>
  Loop::make_repeater()
  {
    return std::static_pointer_cast<EventLoopRepeater>(
        std::make_shared<UVRepeater>(*this, *m_Impl));
  }

  bool
  Loop::inEventLoop() const
  {
    const auto tid = m_EventLoopThreadID.load(std::memory_order_acquire);
    if (tid != std::thread::id{})
      return tid == std::this_thread::get_id();
    // assume we are in it because we haven't started up yet
    return true;
  }

  void
  run_worker_thread(void* arg)
  {
    using Queue_t = llarp::thread::Queue<std::coroutine_handle<>>;
    llarp::util::SetThreadName("llarp-worker");
    auto* queue = reinterpret_cast<Queue_t*>(arg);
    while (auto maybe = queue->popFrontOrDisabled())
    {
      if (*maybe)
        maybe->resume();
    }
  }

  runtime::Task<void>
  Loop::schedule_work()
  {
    struct WorkerAwaiter
    {
      Loop& self;

      bool
      await_ready() const noexcept
      {
        return not self.m_WorkCalls.enabled();
      }

      bool
      await_suspend(std::coroutine_handle<> h) const
      {
        return self.m_WorkCalls.tryPushBack(std::move(h)) == thread::QueueReturn::Success;
      }

      void
      await_resume() const noexcept
      {}
    };
    co_await WorkerAwaiter{.self = *this};
  }

  void
  run_disk_thread(void* arg)
  {
    using Queue_t = llarp::thread::Queue<std::coroutine_handle<>>;
    llarp::util::SetThreadName("llarp-disk");
    log::info(logcat, "Disk worker started");
    auto* queue = reinterpret_cast<Queue_t*>(arg);
    while (auto maybe = queue->popFrontOrDisabled())
    {
      if (*maybe)
        maybe->resume();
    }
    log::info(logcat, "Disk worker ended");
  }

  runtime::Task<void>
  Loop::schedule_slow_work()
  {
    struct DiskAwaiter
    {
      Loop& self;

      bool
      await_ready() const noexcept
      {
        return not self.m_DiskCalls.enabled();
      }

      bool
      await_suspend(std::coroutine_handle<> h) const
      {
        return self.m_DiskCalls.tryPushBack(std::move(h)) == thread::QueueReturn::Success;
      }

      void
      await_resume() const noexcept
      {}
    };
    co_await DiskAwaiter{.self = *this};
  }

  class Poller final : public EventLoopPoller
  {
    struct Waiter
    {
      std::coroutine_handle<> handle{};
      bool ok = false;
    };

    Loop& m_Loop;
    std::shared_ptr<uvw::PollHandle> m_Poll;
    bool m_Closing{false};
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

   public:
    Poller(Loop& loop, uvw::Loop& native_loop, int fd)
        : m_Loop{loop}, m_Poll{native_loop.resource<uvw::PollHandle>(fd)}
    {
      if (not m_Poll)
        throw std::runtime_error{"uvw::PollHandle creation failed"};
      m_Poll->on<uvw::PollEvent>([this](const uvw::PollEvent&, uvw::PollHandle&) {
        if (m_Closing)
          return;
        m_Loop.mark_io_cycle();
        if (m_Waiter)
        {
          m_Readable = false;
          ResumeWaiter(true);
        }
        else
        {
          m_Readable = true;
        }
      });
      m_Poll->on<uvw::ErrorEvent>([this](const uvw::ErrorEvent& ev, uvw::PollHandle&) {
        if (ev.code() == UV_EBADF)
          close();
      });
      m_Poll->on<uvw::CloseEvent>([this](const uvw::CloseEvent&, uvw::PollHandle&) {
        m_Closing = true;
        m_Poll.reset();
        ResumeWaiter(false);
      });
      m_Poll->start(uvw::PollHandle::Event::READABLE);
    }

    ~Poller() override
    {
      close();
    }

    runtime::Task<bool>
    Wait() override
    {
      if (m_Closing or not m_Poll)
        co_return false;
      if (std::exchange(m_Readable, false))
        co_return true;

      struct Awaiter
      {
        Poller& self;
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
          self.m_Waiter = &waiter;
        }

        bool
        await_resume() const noexcept
        {
          return waiter.ok;
        }
      };

      co_return co_await Awaiter{.self = *this, .waiter = {}};
    }

    void
    close() override
    {
      if (m_Closing)
        return;
      m_Closing = true;
      if (m_Poll)
      {
        auto h = std::move(m_Poll);
        h->clear();
        if (not h->closing())
        {
          h->stop();
          h->close();
        }
      }
      ResumeWaiter(false);
    }
  };

  std::shared_ptr<EventLoopPoller>
  Loop::add_poller(int fd)
  {
    auto poller = std::make_shared<Poller>(*this, *m_Impl, fd);
    m_Pollers.emplace_back(poller);
    return poller;
  }

  size_t
  Loop::num_worker_threads() const
  {
    return m_WorkThreads.size();
  }

  TCPConnectionPool&
  Loop::connection_pool()
  {
    return *m_ConnectionPool;
  }

  llarp_time_t
  Loop::time_now() const
  {
    return llarp::time_now_ms();
  }

  void
  Loop::mark_io_cycle() noexcept
  {
    m_IOCycleDirty = true;
  }

}  // namespace llarp::uv
#endif
