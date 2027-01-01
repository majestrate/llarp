#ifdef WITH_LIBUV
#include <llarp/util/alloc.h>
#include <llarp/ev/libuv.hpp>
#include <algorithm>
#include <deque>
#include <limits>
#include <llarp/ev/tcp_handle.hpp>
#include <string_view>

#include <system_error>
#include <uv.h>
#include <memory>
#include <new>
#include <stdexcept>
#include <thread>
#include <type_traits>
#include <cstring>
#include <unistd.h>
#include <netinet/udp.h>

#include <llarp/runtime/actor.hpp>
#include <llarp/runtime/completion_promise.hpp>
#include <llarp/util/atomic_shared_ptr.hpp>
#include <llarp/util/thread/queue.hpp>
#include <llarp/vpn/platform.hpp>
#include <llarp/util/fd.hpp>
#include <llarp/util/logging.hpp>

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

  class UVErrorCategory final : public std::error_category
  {
   public:
    const char*
    name() const noexcept override
    {
      return "libuv";
    }

    std::string
    message(int ev) const override
    {
      return uv_strerror(ev);
    }
  };

  const std::error_category&
  uv_category() noexcept
  {
    static const UVErrorCategory instance{};
    return instance;
  }

  std::error_code
  uv_error_code(int err) noexcept
  {
    if (err == 0)
      return {};
    return std::error_code{err, uv_category()};
  }

  struct CloseableUVHandle
  {
    static constexpr size_t InvalidIndex = std::numeric_limits<size_t>::max();
    void (*close_cb)(::uv_handle_t*) noexcept;
    size_t active_index{InvalidIndex};
  };

  template <typename UVHandle, typename Owner>
  struct HandleBox : CloseableUVHandle
  {
    static_assert(
        std::is_same_v<UVHandle, ::uv_async_t> or std::is_same_v<UVHandle, ::uv_timer_t>
        or std::is_same_v<UVHandle, ::uv_poll_t> or std::is_same_v<UVHandle, ::uv_tcp_t>);

    UVHandle handle{};
    std::weak_ptr<Owner> owner;
    bool closing{false};

    HandleBox() : CloseableUVHandle{.close_cb = &CloseFromWalk}
    {}

    template <typename InitFn, typename... Args>
    static std::shared_ptr<HandleBox>
    Create(Loop& loop, std::string_view err_prefix, InitFn&& init_fn, Args&&... args)
    {
      if (not loop.running() or not loop.raw())
        throw std::runtime_error{fmt::format("{} failed: libuv loop is closed", err_prefix)};
      if (not loop.inEventLoop())
        throw std::logic_error{
            fmt::format("{} failed: must be called on event loop thread", err_prefix)};
      auto box = std::make_shared<HandleBox>();
      loop.retain_handle(box);
      if (auto err = std::invoke(
              std::forward<InitFn>(init_fn), loop.raw(), &box->handle, std::forward<Args>(args)...);
          err != 0)
      {
        (void)loop.release_handle(box.get());
        throw std::runtime_error{fmt::format("{} failed: {}", err_prefix, ::uv_strerror(err))};
      }
      box->attach_data();
      return box;
    }

    void
    attach_data() noexcept
    {
      handle.data = static_cast<CloseableUVHandle*>(this);
    }

    static HandleBox*
    from_handle(::uv_handle_t* h) noexcept
    {
      return h->data ? static_cast<HandleBox*>(static_cast<CloseableUVHandle*>(h->data)) : nullptr;
    }

    static void
    OnClose(::uv_handle_t* h) noexcept
    {
      auto* box = from_handle(h);
      if (not box)
        return;
      h->data = nullptr;
      std::shared_ptr<CloseableUVHandle> keep;
      if (h->loop and h->loop->data)
        keep = static_cast<Loop*>(h->loop->data)->release_handle(box);
      if (auto o = box->owner.lock())
        o->OnHandleClosed();
    }

    static void
    CloseHandle(HandleBox* box, bool stop_first) noexcept
    {
      if (not box or box->closing)
        return;
      box->closing = true;
      auto* h = reinterpret_cast<::uv_handle_t*>(&box->handle);
      if (::uv_is_closing(h))
        return;
      if (stop_first)
      {
        if constexpr (std::is_same_v<UVHandle, ::uv_timer_t>)
          ::uv_timer_stop(&box->handle);
        else if constexpr (std::is_same_v<UVHandle, ::uv_poll_t>)
          ::uv_poll_stop(&box->handle);
        else if constexpr (std::is_same_v<UVHandle, ::uv_tcp_t>)
          ::uv_read_stop(reinterpret_cast<::uv_stream_t*>(&box->handle));
      }
      ::uv_close(h, &OnClose);
    }

    static void
    CloseFromWalk(::uv_handle_t* h) noexcept
    {
      CloseHandle(from_handle(h), true);
    }
  };

  template <typename Box>
  void
  close_uv_box(Loop& loop, std::shared_ptr<Box> box, bool stop_first = false)
  {
    if (not box)
      return;
    if (loop.inEventLoop())
    {
      Box::CloseHandle(box.get(), stop_first);
      return;
    }
    if (not loop.running())
      return;
    loop.spawn([](Loop& l, std::shared_ptr<Box> handle, bool do_stop) -> runtime::Task<void> {
      co_await l.schedule_soon();
      if (not l.inEventLoop() or not l.raw())
        co_return;
      Box::CloseHandle(handle.get(), do_stop);
    }(loop, std::move(box), stop_first));
  }

  ::uv_loop_t*
  Loop::raw() const noexcept
  {
    return m_Impl.get();
  }

  class TCPConnectionImpl : public TCPConnection
  {
    using TCPBox = HandleBox<::uv_tcp_t, TCPConnectionImpl>;

    Loop& m_Loop;
    util::AtomicSharedPtr<TCPBox> m_Box;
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
    OnSent(uv_write_t* req, int status)
    {
      auto* r = static_cast<SendRequest*>(req->data);
      if (status)
        log::warning(logcat, "TCPConnection::Send() write failed: {}", uv_strerror(status));
      if (r)
        r->Completion(status);
    }

    static void
    ReadAlloc(uv_handle_t*, size_t suggested_size, uv_buf_t* buf) noexcept
    {
      const size_t alloc_size =
          std::min<size_t>(suggested_size, std::numeric_limits<uint16_t>::max());
      buf->base = new (std::nothrow) char[alloc_size];
      buf->len = buf->base ? alloc_size : 0;
    }

    static void
    OnRead(uv_stream_t* handle, ssize_t nread, const uv_buf_t* buf)
    {
      const std::unique_ptr<char[]> ptr{buf->base};
      auto* box = TCPBox::from_handle(reinterpret_cast<::uv_handle_t*>(handle));
      if (not box)
        return;
      auto self = box->owner.lock();
      if (not self or self->m_Closing)
        return;

      if (nread == UV_EOF)
      {
        self->BeginClose();
        return;
      }
      if (nread < 0)
      {
        self->PushRecv({std::nullopt, uv_error_code(static_cast<int>(nread))});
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
    TCPConnectionImpl(Loop& loop, TCPConnectionPool& pool) : TCPConnection{pool}, m_Loop{loop}
    {
      m_Box.store(TCPBox::Create(loop, "uv_tcp_init", &::uv_tcp_init), std::memory_order_release);
    }

    void
    init()
    {
      if (auto box = m_Box.load(std::memory_order_acquire))
        box->owner = std::static_pointer_cast<TCPConnectionImpl>(shared_from_this());
    }

    void
    OnHandleClosed()
    {
      auto self = std::move(m_Self);
      m_Box.store(nullptr, std::memory_order_release);
      m_Closing = true;
      m_Closed = true;
      if (auto h = std::exchange(m_RecvWaiter, std::coroutine_handle<>{}))
        h.resume();
      Untrack();
      auto waiters = std::move(m_CloseWaiters);
      m_CloseWaiters.clear();
      for (auto h : waiters)
      {
        if (h)
          h.resume();
      }
    }

    ~TCPConnectionImpl() override
    {
      if (auto box = m_Box.exchange(nullptr, std::memory_order_acq_rel))
        close_uv_box(m_Loop, std::move(box), false);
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
      if (m_Closing)
        return;
      m_Closing = true;
      auto box = m_Box.exchange(nullptr, std::memory_order_acq_rel);
      if (not box)
      {
        m_Closed = true;
        if (auto h = std::exchange(m_RecvWaiter, std::coroutine_handle<>{}))
          h.resume();
        return;
      }
      m_Self = std::static_pointer_cast<TCPConnectionImpl>(weak_from_this().lock());
      close_uv_box(m_Loop, std::move(box), false);
      if (auto h = std::exchange(m_RecvWaiter, std::coroutine_handle<>{}))
        h.resume();
    }

    runtime::Task<void>
    Close() override
    {
      auto self = shared_from_this();
      if (not m_Loop.inEventLoop())
      {
        co_await m_Loop.schedule_soon();
        if (not m_Loop.inEventLoop())
          co_return;
      }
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
      auto box = m_Box.load(std::memory_order_acquire);
      if (m_Closing || not box)
        return UV_EBADF;
      if (auto err = ::uv_tcp_bind(&box->handle, laddr.operator const sockaddr*(), 0); err != 0)
        return err;

      m_LocalAddr = laddr;
      return 0;
    }

    bool
    Start() override
    {
      auto box = m_Box.load(std::memory_order_acquire);
      if (m_Closing || not box)
        return false;
      if (auto err =
              ::uv_read_start(reinterpret_cast<uv_stream_t*>(&box->handle), &ReadAlloc, &OnRead);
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
      if (m_Closing || not m_Box.load(std::memory_order_acquire))
        co_return uv_error_code(UV_EBADF);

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
          auto box = conn->m_Box.load(std::memory_order_acquire);
          if (conn->m_Closing || not box)
          {
            req.status = UV_EBADF;
            return false;
          }
          req.handle = h;
          req.req.data = &req;
          ::uv_buf_t buf = uv_buf_init(req.ptr(), req.size());
          if (auto ret = ::uv_write(
                  &req.req, reinterpret_cast<uv_stream_t*>(&box->handle), &buf, 1, &OnSent);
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
          return uv_error_code(req.status);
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
    using TCPBox = HandleBox<::uv_tcp_t, TCPAcceptorImpl>;

    Loop& m_Loop;
    util::AtomicSharedPtr<TCPBox> m_Box;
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
      auto* box = TCPBox::from_handle(reinterpret_cast<::uv_handle_t*>(handle));
      if (not box)
        return;
      auto self = box->owner.lock();
      if (not self or self->m_Closing)
        return;
      if (status)
      {
        self->PushAccept({nullptr, uv_error_code(status)});
        return;
      }
      std::shared_ptr<TCPConnectionImpl> conn;
      try
      {
        conn = std::static_pointer_cast<TCPConnectionImpl>(self->MakeConn());
      }
      catch (const std::exception& ex)
      {
        log::error(logcat, "TCPAcceptor: MakeConn() threw: {}", ex.what());
        self->PushAccept({nullptr, uv_error_code(UV_ENOMEM)});
        return;
      }
      if (not conn)
      {
        self->PushAccept({nullptr, std::error_code{ESHUTDOWN, std::generic_category()}});
        return;
      }
      auto conn_box = conn->m_Box.load(std::memory_order_acquire);
      if (not conn_box)
      {
        conn->BeginClose();
        self->PushAccept({nullptr, std::error_code{ESHUTDOWN, std::generic_category()}});
        return;
      }
      if (auto err = ::uv_accept(handle, reinterpret_cast<uv_stream_t*>(&conn_box->handle));
          err != 0)
      {
        log::error(logcat, "TCPAcceptor: uv_accept(): {}", uv_strerror(err));
        conn->BeginClose();
        self->PushAccept({nullptr, uv_error_code(err)});
        return;
      }
      self->PushAccept({std::move(conn), std::error_code{}});
    }

   public:
    TCPAcceptorImpl(Loop& loop, TCPConnectionPool& pool) : TCPAcceptor{pool}, m_Loop{loop}
    {
      m_Box.store(
          TCPBox::Create(loop, "TCPAcceptor uv_tcp_init", &::uv_tcp_init),
          std::memory_order_release);
    }

    void
    init()
    {
      if (auto box = m_Box.load(std::memory_order_acquire))
        box->owner = std::static_pointer_cast<TCPAcceptorImpl>(shared_from_this());
    }

    void
    OnHandleClosed()
    {
      auto self = std::move(m_Self);
      m_Box.store(nullptr, std::memory_order_release);
      m_Closing = true;
      if (auto h = std::exchange(m_AcceptWaiter, std::coroutine_handle<>{}))
        h.resume();
      Untrack();
    }

    ~TCPAcceptorImpl() override
    {
      if (auto box = m_Box.exchange(nullptr, std::memory_order_acq_rel))
        close_uv_box(m_Loop, std::move(box), false);
    }

    bool
    Bind(SockAddr addr) override
    {
      auto box = m_Box.load(std::memory_order_acquire);
      if (m_Closing || not box)
        return false;
      if (auto err = ::uv_tcp_bind(&box->handle, addr.operator const sockaddr*(), 0); err != 0)
      {
        log::error(logcat, "TCPAcceptor::Bind() uv_tcp_bind() failed: {}", uv_strerror(err));
        return false;
      }

      if (auto err = ::uv_listen(reinterpret_cast<uv_stream_t*>(&box->handle), 5, &OnNewConn);
          err != 0)
      {
        log::error(logcat, "TCPAcceptor::Bind() uv_listen() failed: {}", uv_strerror(err));
        return false;
      }

      sockaddr_storage ss{};
      int len = sizeof(ss);
      if (::uv_tcp_getsockname(&box->handle, reinterpret_cast<sockaddr*>(&ss), &len) == 0)
        m_LocalAddr = SockAddr{reinterpret_cast<const sockaddr&>(ss)};
      else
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

        struct WaiterGuard
        {
          std::coroutine_handle<>& slot;
          ~WaiterGuard()
          {
            slot = {};
          }
        } guard{.slot = m_AcceptWaiter};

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
      if (not m_Loop.inEventLoop())
      {
        if (not m_Loop.running())
          return;
        auto weak = weak_from_this();
        m_Loop.spawn([](Loop& l, std::weak_ptr<TCPAcceptor> w) -> runtime::Task<void> {
          co_await l.schedule_soon();
          if (not l.inEventLoop())
            co_return;
          if (auto self = w.lock())
            self->Close();
        }(m_Loop, std::move(weak)));
        return;
      }
      if (m_Closing)
        return;
      m_Closing = true;
      auto box = m_Box.exchange(nullptr, std::memory_order_acq_rel);
      if (not box)
      {
        if (auto h = std::exchange(m_AcceptWaiter, std::coroutine_handle<>{}))
          h.resume();
        return;
      }
      m_Self = std::static_pointer_cast<TCPAcceptorImpl>(weak_from_this().lock());
      close_uv_box(m_Loop, std::move(box), false);
    }
  };

  class TCPConnectionPoolImpl : public TCPConnectionPool
  {
    Loop& m_Loop;
    std::vector<std::weak_ptr<TCPConnectionImpl>> m_TrackedConnections;
    std::vector<std::weak_ptr<TCPAcceptorImpl>> m_TrackedAcceptors;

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

    std::shared_ptr<TCPConnectionImpl>
    MakeConnectionImpl(std::optional<SockAddr> local, int& out_err)
    {
      out_err = 0;
      if (not m_Loop.running() or not m_Loop.raw())
      {
        out_err = UV_EINVAL;
        return nullptr;
      }
      auto conn = std::make_shared<TCPConnectionImpl>(m_Loop, *this);
      conn->init();
      m_TrackedConnections.emplace_back(conn);
      if (local)
      {
        if (auto err = conn->Bind(*local); err < 0)
        {
          log::error(logcat, "TCPConnection::Bind() failed: {}", uv_strerror(err));
          conn->BeginClose();
          out_err = err;
          return nullptr;
        }
      }
      return conn;
    }

   public:
    friend TCPAcceptorImpl;

    explicit TCPConnectionPoolImpl(Loop& loop) : m_Loop{loop}
    {}

    ~TCPConnectionPoolImpl() override = default;

    void
    PruneExpired()
    {
      std::erase_if(m_TrackedConnections, [](const auto& w) { return w.expired(); });
      std::erase_if(m_TrackedAcceptors, [](const auto& w) { return w.expired(); });
    }

    size_t
    TrackedCount() const noexcept
    {
      return m_TrackedConnections.size() + m_TrackedAcceptors.size();
    }

    runtime::Task<ConnectResult>
    Connect(SockAddr remote_addr, std::optional<SockAddr> local_addr) override
    {
      int err = 0;
      auto conn_ptr = MakeConnectionImpl(local_addr, err);
      if (not conn_ptr)
        co_return ConnectResult{nullptr, uv_error_code(err)};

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
          auto box = ctx.conn->m_Box.load(std::memory_order_acquire);
          if (ctx.conn->m_Closing || not box)
          {
            ctx.status = UV_EBADF;
            return false;
          }
          ctx.handle = h;
          ctx.req.data = &ctx;
          if (auto ret = ::uv_tcp_connect(
                  &ctx.req, &box->handle, remote.operator const sockaddr*(), &OnConnectResult);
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
          return {std::move(ctx.conn), uv_error_code(ctx.status)};
        }
      };

      co_return co_await ConnectAwaiter{
          .ctx = ConnectContext{std::move(conn_ptr)}, .remote = remote_addr};
    }

    std::shared_ptr<TCPConnection>
    MakeConnection(std::optional<SockAddr> local) override
    {
      int err = 0;
      return std::static_pointer_cast<TCPConnection>(MakeConnectionImpl(std::move(local), err));
    }

    std::shared_ptr<TCPAcceptor>
    CreateAcceptor() override
    {
      auto acceptor = std::make_shared<TCPAcceptorImpl>(m_Loop, *this);
      acceptor->init();
      m_TrackedAcceptors.emplace_back(acceptor);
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
      auto tracked_conns = std::move(m_TrackedConnections);
      m_TrackedConnections.clear();
      for (auto& weak : tracked_conns)
      {
        if (auto conn = weak.lock())
          conn->BeginClose();
      }
      auto tracked_acceptors = std::move(m_TrackedAcceptors);
      m_TrackedAcceptors.clear();
      for (auto& weak : tracked_acceptors)
      {
        if (auto acceptor = weak.lock())
          acceptor->Close();
      }
    }
  };

  class UVWakeup final : public EventLoopWakeup, public std::enable_shared_from_this<UVWakeup>
  {
    struct Waiter
    {
      static constexpr uint8_t Waiting = 0;
      static constexpr uint8_t ClaimedBySuspend = 1;
      static constexpr uint8_t ClaimedByNotifier = 2;

      std::atomic<uint8_t> state{Waiting};
      std::coroutine_handle<> handle{};
      bool ok = false;
    };

    static constexpr uint32_t ClosingBit = 1u << 31u;
    using AsyncBox = HandleBox<::uv_async_t, UVWakeup>;

    Loop& m_Loop;
    util::AtomicSharedPtr<AsyncBox> async;
    std::atomic<uint32_t> m_SendState{0};
    std::atomic<bool> m_Stopped{false};
    std::atomic<bool> m_Pending{false};
    util::AtomicSharedPtr<Waiter> m_Waiter;

    static void
    OnAsyncCb(::uv_async_t* h)
    {
      auto* box = AsyncBox::from_handle(reinterpret_cast<::uv_handle_t*>(h));
      if (not box)
        return;
      if (auto self = box->owner.lock())
        self->OnAsync();
    }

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
            ::uv_async_send(&h->handle);
          m_SendState.fetch_sub(1, std::memory_order_release);
          return;
        }
      }
    }

    void
    drain_senders_and_close_async()
    {
      m_SendState.fetch_or(ClosingBit, std::memory_order_acq_rel);
      while ((m_SendState.load(std::memory_order_acquire) & ~ClosingBit) != 0)
        std::this_thread::yield();
      if (auto h = async.exchange(nullptr, std::memory_order_acq_rel))
        close_uv_box(m_Loop, std::move(h), false);
    }

    bool
    try_resume_waiter(bool ok, bool clear_pending = false)
    {
      if (auto w = m_Waiter.exchange(nullptr, std::memory_order_seq_cst))
      {
        uint8_t expected = Waiter::Waiting;
        if (w->state.compare_exchange_strong(
                expected, Waiter::ClaimedByNotifier, std::memory_order_acq_rel))
        {
          if (clear_pending)
            m_Pending.store(false, std::memory_order_release);
          w->ok = ok;
          w->handle.resume();
          return true;
        }
      }
      return false;
    }

    void
    OnAsync()
    {
      if (m_Stopped.load(std::memory_order_seq_cst))
      {
        drain_senders_and_close_async();
        (void)try_resume_waiter(false);
        return;
      }
      m_Loop.mark_io_cycle();
      if (not try_resume_waiter(true, true))
        m_Pending.store(true, std::memory_order_seq_cst);
    }

   public:
    explicit UVWakeup(Loop& loop) : m_Loop{loop}
    {
      async.store(
          AsyncBox::Create(loop, "uv_async_init", &::uv_async_init, &OnAsyncCb),
          std::memory_order_release);
    }

    void
    init()
    {
      if (auto box = async.load(std::memory_order_acquire))
        box->owner = weak_from_this();
    }

    void
    OnHandleClosed()
    {
      m_Stopped.store(true, std::memory_order_seq_cst);
      m_SendState.fetch_or(ClosingBit, std::memory_order_acq_rel);
      async.store(nullptr, std::memory_order_release);
      (void)try_resume_waiter(false);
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
      auto self = weak_from_this().lock();
      const bool was_stopped = m_Stopped.exchange(true, std::memory_order_seq_cst);
      if (m_Loop.inEventLoop())
      {
        drain_senders_and_close_async();
        (void)try_resume_waiter(false);
        return;
      }
      if (not was_stopped)
        send_async();
    }

    runtime::Task<bool>
    Wait() override
    {
      auto self = shared_from_this();
      if (self->m_Stopped.load(std::memory_order_seq_cst))
        co_return false;
      if (self->m_Loop.inEventLoop() and self->m_Pending.exchange(false, std::memory_order_seq_cst))
        co_return true;

      struct Awaiter
      {
        std::shared_ptr<UVWakeup> self;
        std::shared_ptr<Waiter> waiter = std::make_shared<Waiter>();

        bool
        await_ready() const noexcept
        {
          return false;
        }

        bool
        await_suspend(std::coroutine_handle<> h) noexcept
        {
          auto s = self;
          auto w = waiter;
          w->handle = h;
          s->m_Waiter.store(w, std::memory_order_seq_cst);
          if (s->m_Stopped.load(std::memory_order_seq_cst))
          {
            uint8_t expected = Waiter::Waiting;
            if (w->state.compare_exchange_strong(
                    expected, Waiter::ClaimedBySuspend, std::memory_order_acq_rel))
            {
              w->ok = false;
              w->handle = {};
              return false;
            }
            return true;
          }
          if (s->m_Loop.inEventLoop() and s->m_Pending.exchange(false, std::memory_order_seq_cst))
          {
            uint8_t expected = Waiter::Waiting;
            if (w->state.compare_exchange_strong(
                    expected, Waiter::ClaimedBySuspend, std::memory_order_acq_rel))
            {
              w->ok = true;
              w->handle = {};
              return false;
            }
            // Restore pending wakeup consumed after notifier already claimed `w`.
            s->m_Pending.store(true, std::memory_order_seq_cst);
            return true;
          }
          return true;
        }

        bool
        await_resume() const noexcept
        {
          return waiter->ok;
        }
      };

      co_return co_await Awaiter{.self = std::move(self)};
    }

    ~UVWakeup() override
    {
      m_Stopped.store(true, std::memory_order_seq_cst);
      drain_senders_and_close_async();
      (void)try_resume_waiter(false);
    }
  };

  class UVRepeater final : public EventLoopRepeater, public std::enable_shared_from_this<UVRepeater>
  {
    struct Waiter
    {
      static constexpr uint8_t Waiting = 0;
      static constexpr uint8_t ClaimedBySuspend = 1;
      static constexpr uint8_t ClaimedByNotifier = 2;

      std::atomic<uint8_t> state{Waiting};
      std::coroutine_handle<> handle{};
      bool ok = false;
    };

    using TimerBox = HandleBox<::uv_timer_t, UVRepeater>;

    Loop& m_Loop;
    util::AtomicSharedPtr<TimerBox> timer;
    std::atomic<bool> m_Stopped{false};
    std::atomic<bool> m_Pending{false};
    util::AtomicSharedPtr<Waiter> m_Waiter;

    static void
    OnTimerCb(::uv_timer_t* h)
    {
      auto* box = TimerBox::from_handle(reinterpret_cast<::uv_handle_t*>(h));
      if (not box)
        return;
      auto self = box->owner.lock();
      if (not self)
        return;
      if (self->m_Stopped.load(std::memory_order_seq_cst))
      {
        (void)self->ResumeWaiter(false);
        return;
      }
      self->m_Loop.mark_io_cycle();
      if (not self->ResumeWaiter(true, true))
        self->m_Pending.store(true, std::memory_order_seq_cst);
    }

    bool
    ResumeWaiter(bool ok, bool clear_pending = false)
    {
      if (auto w = m_Waiter.exchange(nullptr, std::memory_order_seq_cst))
      {
        uint8_t expected = Waiter::Waiting;
        if (w->state.compare_exchange_strong(
                expected, Waiter::ClaimedByNotifier, std::memory_order_acq_rel))
        {
          if (clear_pending)
            m_Pending.store(false, std::memory_order_release);
          w->ok = ok;
          w->handle.resume();
          return true;
        }
      }
      return false;
    }

    void
    stop_impl(bool in_dtor)
    {
      if (m_Stopped.exchange(true, std::memory_order_seq_cst))
        return;
      if (auto h = timer.exchange(nullptr, std::memory_order_acq_rel))
        close_uv_box(m_Loop, std::move(h), true);
      if (m_Loop.inEventLoop())
      {
        (void)ResumeWaiter(false);
        return;
      }
      if (not in_dtor and m_Loop.running())
      {
        auto weak = weak_from_this();
        m_Loop.spawn([](Loop& l, std::weak_ptr<UVRepeater> w) -> runtime::Task<void> {
          co_await l.schedule_soon();
          if (not l.inEventLoop())
            co_return;
          if (auto self = w.lock())
            (void)self->ResumeWaiter(false);
        }(m_Loop, std::move(weak)));
      }
    }

   public:
    explicit UVRepeater(Loop& loop) : m_Loop{loop}
    {
      timer.store(
          TimerBox::Create(loop, "uv_timer_init", &::uv_timer_init), std::memory_order_release);
    }

    void
    init()
    {
      if (auto box = timer.load(std::memory_order_acquire))
        box->owner = weak_from_this();
    }

    void
    OnHandleClosed()
    {
      m_Stopped.store(true, std::memory_order_seq_cst);
      timer.store(nullptr, std::memory_order_release);
      (void)ResumeWaiter(false);
    }

    void
    start(llarp_time_t every) override
    {
      if (m_Stopped.load(std::memory_order_seq_cst))
        return;
      const auto ms = static_cast<uint64_t>(std::max<llarp_time_t::rep>(0, every.count()));
      if (m_Loop.inEventLoop())
      {
        if (auto h = timer.load(std::memory_order_acquire); h and not h->closing)
          ::uv_timer_start(&h->handle, &OnTimerCb, ms, ms);
        return;
      }
      if (not m_Loop.running())
        return;
      auto weak = weak_from_this();
      m_Loop.spawn(
          [](Loop& l, std::weak_ptr<UVRepeater> w, uint64_t interval_ms) -> runtime::Task<void> {
            co_await l.schedule_soon();
            if (not l.inEventLoop() or not l.raw())
              co_return;
            if (auto self = w.lock())
            {
              if (self->m_Stopped.load(std::memory_order_seq_cst))
                co_return;
              if (auto h = self->timer.load(std::memory_order_acquire); h and not h->closing)
                ::uv_timer_start(&h->handle, &OnTimerCb, interval_ms, interval_ms);
            }
          }(m_Loop, std::move(weak), ms));
    }

    runtime::Task<bool>
    Wait() override
    {
      auto self = shared_from_this();
      if (self->m_Stopped.load(std::memory_order_seq_cst))
        co_return false;
      if (self->m_Pending.exchange(false, std::memory_order_seq_cst))
        co_return true;

      struct Awaiter
      {
        std::shared_ptr<UVRepeater> self;
        std::shared_ptr<Waiter> waiter = std::make_shared<Waiter>();

        bool
        await_ready() const noexcept
        {
          return false;
        }

        bool
        await_suspend(std::coroutine_handle<> h) noexcept
        {
          auto s = self;
          auto w = waiter;
          w->handle = h;
          s->m_Waiter.store(w, std::memory_order_seq_cst);
          if (s->m_Stopped.load(std::memory_order_seq_cst))
          {
            uint8_t expected = Waiter::Waiting;
            if (w->state.compare_exchange_strong(
                    expected, Waiter::ClaimedBySuspend, std::memory_order_acq_rel))
            {
              w->ok = false;
              w->handle = {};
              return false;
            }
            return true;
          }
          if (s->m_Pending.exchange(false, std::memory_order_seq_cst))
          {
            uint8_t expected = Waiter::Waiting;
            if (w->state.compare_exchange_strong(
                    expected, Waiter::ClaimedBySuspend, std::memory_order_acq_rel))
            {
              w->ok = true;
              w->handle = {};
              return false;
            }
            s->m_Pending.store(true, std::memory_order_seq_cst);
            return true;
          }
          return true;
        }

        bool
        await_resume() const noexcept
        {
          return waiter->ok;
        }
      };

      co_return co_await Awaiter{.self = std::move(self)};
    }

    void
    stop() override
    {
      auto self = weak_from_this().lock();
      stop_impl(false);
    }

    ~UVRepeater() override
    {
      stop_impl(true);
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

      Waiter waiter{};
      struct WaiterGuard
      {
        Waiter*& slot;
        Waiter* expected;
        ~WaiterGuard()
        {
          if (slot == expected)
            slot = nullptr;
        }
      } guard{.slot = m_Waiter, .expected = &waiter};

      struct Awaiter
      {
        UVTicker& self;
        Waiter& waiter;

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

      co_return co_await Awaiter{.self = *this, .waiter = waiter};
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
      auto self = shared_from_this();
      std::vector<UDPPacket> batch;
      while (auto maybe = self->m_Gather.tryPopFront())
        batch.emplace_back(std::move(*maybe));
      if (not batch.empty())
      {
        self->m_Loop.mark_io_cycle();
        co_return batch;
      }
      if (self->m_Closed.load(std::memory_order_seq_cst))
        co_return batch;

      struct RecvAwaiter
      {
        std::shared_ptr<UDPHandle> self;
        std::shared_ptr<RecvWaiter> waiter = std::make_shared<RecvWaiter>();

        bool
        await_ready() const noexcept
        {
          return false;
        }

        bool
        await_suspend(std::coroutine_handle<> h) noexcept
        {
          auto s = self;
          auto w = waiter;
          w->handle = h;
          s->m_RecvWaiter.store(w, std::memory_order_seq_cst);
          if (not s->m_Gather.empty() or s->m_Closed.load(std::memory_order_seq_cst))
          {
            uint8_t expected = RecvWaiter::Waiting;
            if (w->state.compare_exchange_strong(
                    expected, RecvWaiter::ClaimedBySuspend, std::memory_order_acq_rel))
            {
              while (auto maybe = s->m_Gather.tryPopFront())
                w->packets.emplace_back(std::move(*maybe));
              w->handle = {};
              return false;
            }
          }
          return true;
        }

        std::vector<UDPPacket>
        await_resume() noexcept
        {
          return std::move(waiter->packets);
        }
      };

      auto packets = co_await RecvAwaiter{.self = std::move(self)};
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

    std::optional<detail::SendMMsgResult>
    TrySendMMsg(const SockAddr& dest, std::span<const std::span<const byte_t>> bufs) override
    {
      struct FDUserGuard
      {
        UDPHandle& self;
        ~FDUserGuard() noexcept
        {
          if (self.m_ActiveFDUsers.fetch_sub(1, std::memory_order_seq_cst) == 1)
          {
            if (auto ftr = self.m_CloseWaiter.exchange(nullptr, std::memory_order_seq_cst))
            {
              runtime::CompletionPromise prom{std::move(ftr)};
              prom.finish(true);
            }
          }
        }
      };

      m_ActiveFDUsers.fetch_add(1, std::memory_order_seq_cst);
      FDUserGuard guard{*this};
      if (m_Closed.load(std::memory_order_seq_cst))
        return std::nullopt;
      const int fd = m_FD.load(std::memory_order_acquire);
      if (fd < 0)
        return std::nullopt;
      return detail::udp_sendmmsg(fd, dest, bufs);
    }

    void
    close() override;

    ~UDPHandle() override;

   private:
    struct RecvWaiter
    {
      static constexpr uint8_t Waiting = 0;
      static constexpr uint8_t ClaimedBySuspend = 1;
      static constexpr uint8_t ClaimedByNotifier = 2;

      std::atomic<uint8_t> state{Waiting};
      std::coroutine_handle<> handle{};
      std::vector<UDPPacket> packets;
    };

    enum class CloseState : uint8_t
    {
      Open,
      Closing,
      Closed,
    };

    // (remote_addr, data)
    using Event_t = std::pair<SockAddr, OwnedBuffer>;
    Loop& m_Loop;
    std::atomic<int> m_FD{-1};
    SockAddr m_LocalAddr{};

    std::vector<std::jthread> m_ReaderThreads;
    thread::Queue<UDPPacket> m_Gather;
    std::shared_ptr<std::atomic<CloseState>> m_CloseState =
        std::make_shared<std::atomic<CloseState>>(CloseState::Open);
    std::atomic<bool> m_Closed{false};
    std::atomic<size_t> m_ActiveFDUsers{0};
    util::AtomicSharedPtr<runtime::CompletionFuture> m_CloseWaiter;
    util::AtomicSharedPtr<RecvWaiter> m_RecvWaiter;

    std::vector<Event_t> m_SendQueue;
    std::shared_ptr<EventLoopWakeup> m_SendWakeup, m_RecvWakeup;
    DirectRecvCallback_t m_DirectRecv;

    void
    resume_recv_waiter(bool drain_packets)
    {
      if (auto w = m_RecvWaiter.exchange(nullptr, std::memory_order_seq_cst))
      {
        uint8_t expected = RecvWaiter::Waiting;
        if (w->state.compare_exchange_strong(
                expected, RecvWaiter::ClaimedByNotifier, std::memory_order_acq_rel))
        {
          if (drain_packets)
          {
            while (auto maybe = m_Gather.tryPopFront())
              w->packets.emplace_back(std::move(*maybe));
          }
          w->handle.resume();
        }
      }
    }

    runtime::Task<bool>
    SendAsync(SockAddr dest, OwnedBuffer buf)
    {
      auto self = shared_from_this();
      co_await m_Loop.schedule();
      if (not m_Loop.inEventLoop() or self->m_Closed.load(std::memory_order_acquire))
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
#ifdef __linux__
            const int ret = detail::call_sendmmsg(
                *maybe_fd,
                msgs.data() + offset,
                static_cast<unsigned int>(msgs.size() - offset),
                send_flags);
#else
            const int ret =
                ::sendmmsg(*maybe_fd, msgs.data() + offset, msgs.size() - offset, send_flags);
#endif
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
        if (self->m_Closed.load(std::memory_order_seq_cst))
        {
          self->resume_recv_waiter(false);
          co_return;
        }
        if (self->m_Gather.empty())
          continue;
        self->resume_recv_waiter(true);
      }
      if (auto self = weak.lock())
        self->resume_recv_waiter(false);
    }

    void
    reset_handle(int num_threads)
    {
      if (num_threads <= 0)
        num_threads = std::thread::hardware_concurrency();

      if (not m_ReaderThreads.empty() or m_FD.load(std::memory_order_acquire) >= 0 or m_RecvWakeup
          or m_SendWakeup)
        close();
      m_Closed.store(false, std::memory_order_release);
      m_CloseState->store(CloseState::Open, std::memory_order_release);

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

#ifdef __linux__
            const int ret = detail::call_recvmmsg(
                *maybe_fd, msgs.data(), RecvBatchSize, MSG_WAITFORONE, nullptr);
#else
            const int ret =
                ::recvmmsg(*maybe_fd, msgs.data(), RecvBatchSize, MSG_WAITFORONE, nullptr);
#endif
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
    prune_expired_handles();
    auto tickers = m_tickers;
    for (auto& weak : tickers)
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
    if (m_StopRequested.load(std::memory_order_acquire))
      stop();
  }

  void
  Loop::OnWakeUp(::uv_async_t* handle)
  {
    if (auto* self = static_cast<Loop*>(handle->data))
      self->tick_event_loop();
  }

  void
  Loop::OnCheck(::uv_check_t* handle)
  {
    if (auto* self = static_cast<Loop*>(handle->data);
        self and std::exchange(self->m_IOCycleDirty, false))
      self->io_cycle_complete();
  }

  Loop::Loop(size_t queue_size, size_t worker_threads)
      : llarp::EventLoop{}
      , m_LogicCalls{queue_size}
      , m_DiskCalls{128}
      , m_WorkCalls{std::max<size_t>(1, 512 * worker_threads)}
  {
#ifdef LOKINET_DEBUG
    last_time = 0;
    loop_run_count = 0;
#endif

    ::signal(SIGPIPE, SIG_IGN);

    m_ConnectionPool = std::make_shared<TCPConnectionPoolImpl>(*this);

    m_Impl = std::make_unique<::uv_loop_t>();
    if (auto err = ::uv_loop_init(m_Impl.get()); err != 0)
    {
      m_Impl.reset();
      throw std::runtime_error{
          fmt::format("Failed to construct libuv loop: {}", ::uv_strerror(err))};
    }
    m_Impl->data = this;

    m_Run.store(true);
    m_nextID.store(0);

    auto wakeup_handle = std::make_unique<::uv_async_t>();
    if (auto err = ::uv_async_init(m_Impl.get(), wakeup_handle.get(), &Loop::OnWakeUp); err != 0)
    {
      ::uv_loop_close(m_Impl.get());
      m_Impl.reset();
      throw std::runtime_error{fmt::format("Failed to create libuv async: {}", ::uv_strerror(err))};
    }
    wakeup_handle->data = this;
    m_WakeUp = std::move(wakeup_handle);

    auto check_handle = std::make_unique<::uv_check_t>();
    if (auto err = ::uv_check_init(m_Impl.get(), check_handle.get()); err != 0)
    {
      shutdown_loop_impl();
      throw std::runtime_error{fmt::format("Failed to create libuv check: {}", ::uv_strerror(err))};
    }
    check_handle->data = this;
    m_Check = std::move(check_handle);
    if (auto err = ::uv_check_start(m_Check.get(), &Loop::OnCheck); err != 0)
    {
      shutdown_loop_impl();
      throw std::runtime_error{fmt::format("Failed to start libuv check: {}", ::uv_strerror(err))};
    }

    try
    {
      m_DiskThread =
          std::make_unique<std::thread>([queue = &m_DiskCalls]() { run_disk_thread(queue); });

      while (worker_threads > 0)
      {
        m_WorkThreads.emplace_back([queue = &m_WorkCalls]() { run_worker_thread(queue); });
        worker_threads--;
      }
    }
    catch (...)
    {
      m_Run.store(false, std::memory_order_release);
      m_WorkCalls.disable();
      for (auto& t : m_WorkThreads)
      {
        if (t.joinable())
          t.join();
      }
      m_WorkThreads.clear();
      m_DiskCalls.disable();
      if (m_DiskThread and m_DiskThread->joinable())
        m_DiskThread->join();
      m_DiskThread.reset();
      shutdown_loop_impl();
      throw;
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
    if (not m_Impl)
      return;
    m_EventLoopThreadID.store(std::this_thread::get_id(), std::memory_order_seq_cst);
    if (m_Run.load(std::memory_order_acquire)
        and not m_StopRequested.load(std::memory_order_seq_cst))
      ::uv_run(m_Impl.get(), UV_RUN_DEFAULT);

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

    m_LogicCalls.disable();
    FlushLogic();
    close_tracked_handles();

    m_WakeupState.fetch_or(WakeupClosingBit, std::memory_order_acq_rel);
    while ((m_WakeupState.load(std::memory_order_acquire) & ~WakeupClosingBit) != 0)
      std::this_thread::yield();

    shutdown_loop_impl();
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
          ::uv_async_send(m_WakeUp.get());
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
    if (not resume_on.running())
      co_return;
    try
    {
      co_await resume_on.invoke([] {});
    }
    catch (const runtime::ActorNotRunning&)
    {
      co_return;
    }
  }

  runtime::Task<void>
  Loop::sleep_on_loop(llarp_time_t delay_ms)
  {
    log::trace(logcat, "Loop::sleep()");
#ifdef TESTNET_SPEED
    delay_ms *= TESTNET_SPEED;
#endif
    if (delay_ms <= 0ms)
      co_return;

    if (not inEventLoop())
    {
      const auto target_time = time_now() + delay_ms;
      co_await schedule_soon();
      if (not inEventLoop())
        co_return;
      delay_ms = target_time - time_now();
      if (delay_ms <= 0ms)
        co_return;
    }

    if (not m_Run.load(std::memory_order_acquire) || not m_Impl)
      co_return;

    struct SleepTimer : CloseableUVHandle
    {
      ::uv_timer_t handle{};
      Loop& loop;
      std::coroutine_handle<> coro{};

      SleepTimer(Loop& l, std::coroutine_handle<> h)
          : CloseableUVHandle{.close_cb = &CloseAndDelete}, loop{l}, coro{h}
      {}

      void
      attach_data() noexcept
      {
        handle.data = static_cast<CloseableUVHandle*>(this);
      }

      static SleepTimer*
      from_handle(::uv_handle_t* h) noexcept
      {
        return h->data ? static_cast<SleepTimer*>(static_cast<CloseableUVHandle*>(h->data))
                       : nullptr;
      }

      static void
      OnClose(::uv_handle_t* h) noexcept
      {
        auto* self = from_handle(h);
        if (not self)
          return;
        h->data = nullptr;
        auto c = std::exchange(self->coro, std::coroutine_handle<>{});
        delete self;
        if (c)
          c.resume();
      }

      static void
      CloseAndDelete(::uv_handle_t* h) noexcept
      {
        if (not ::uv_is_closing(h))
        {
          ::uv_timer_stop(reinterpret_cast<::uv_timer_t*>(h));
          ::uv_close(h, &OnClose);
        }
      }

      static void
      OnTimer(::uv_timer_t* t)
      {
        auto* self = from_handle(reinterpret_cast<::uv_handle_t*>(t));
        if (not self)
          return;
        self->loop.mark_io_cycle();
        ::uv_timer_stop(t);
        auto c = std::exchange(self->coro, std::coroutine_handle<>{});
        if (not ::uv_is_closing(reinterpret_cast<::uv_handle_t*>(t)))
          ::uv_close(reinterpret_cast<::uv_handle_t*>(t), &OnClose);
        if (c)
          c.resume();
      }
    };

    struct SleepAwaiter
    {
      Loop& self;
      ::uv_loop_t* loop;
      llarp_time_t delay;

      bool
      await_ready() const noexcept
      {
        return false;
      }

      bool
      await_suspend(std::coroutine_handle<> h) const
      {
        auto timer = std::make_unique<SleepTimer>(self, h);
        if (::uv_timer_init(loop, &timer->handle) != 0)
          return false;
        const auto ms = static_cast<uint64_t>(std::max<llarp_time_t::rep>(0, delay.count()));
        if (::uv_timer_start(&timer->handle, &SleepTimer::OnTimer, ms, 0) != 0)
        {
          auto* raw_timer = timer.release();
          raw_timer->attach_data();
          raw_timer->coro = {};
          ::uv_close(reinterpret_cast<::uv_handle_t*>(&raw_timer->handle), &SleepTimer::OnClose);
          return false;
        }
        auto* raw_timer = timer.release();
        raw_timer->attach_data();
        return true;
      }

      void
      await_resume() const noexcept
      {}
    };

    co_await SleepAwaiter{.self = *this, .loop = m_Impl.get(), .delay = delay_ms};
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

    m_Run.store(false, std::memory_order_release);

    m_LogicCalls.disable();
    FlushLogic();

    m_WakeupState.fetch_or(WakeupClosingBit, std::memory_order_acq_rel);
    while ((m_WakeupState.load(std::memory_order_acquire) & ~WakeupClosingBit) != 0)
      std::this_thread::yield();

    if (m_Impl)
    {
      close_tracked_handles();
      shutdown_loop_impl();
    }
  }

  void
  Loop::track_udp(std::weak_ptr<llarp::UDPHandle> udp)
  {
    m_UDPHandles.emplace_back(std::move(udp));
  }

  size_t
  Loop::tracked_handle_count() const noexcept
  {
    size_t count = m_UDPHandles.size() + m_Wakers.size() + m_Repeaters.size() + m_Pollers.size()
        + m_tickers.size();
    if (m_ConnectionPool)
      count += std::static_pointer_cast<TCPConnectionPoolImpl>(m_ConnectionPool)->TrackedCount();
    return count;
  }

  void
  Loop::prune_expired_handles()
  {
    if (m_ConnectionPool)
      std::static_pointer_cast<TCPConnectionPoolImpl>(m_ConnectionPool)->PruneExpired();
    std::erase_if(m_UDPHandles, [](const auto& w) { return w.expired(); });
    std::erase_if(m_Wakers, [](const auto& w) { return w.expired(); });
    std::erase_if(m_Repeaters, [](const auto& w) { return w.expired(); });
    std::erase_if(m_Pollers, [](const auto& w) { return w.expired(); });
    std::erase_if(m_tickers, [](const auto& w) { return w.expired(); });
  }

  void
  Loop::retain_handle(std::shared_ptr<CloseableUVHandle> handle)
  {
    if (not inEventLoop())
      throw std::logic_error{"retain_handle failed: must be called on event loop thread"};
    if (not handle)
      throw std::logic_error{"retain_handle failed: null handle"};
    if (handle->active_index != CloseableUVHandle::InvalidIndex)
      throw std::logic_error{"retain_handle failed: handle already retained"};
    const size_t idx = m_ActiveHandles.size();
    m_ActiveHandles.emplace_back(std::move(handle));
    m_ActiveHandles[idx]->active_index = idx;
  }

  std::shared_ptr<CloseableUVHandle>
  Loop::release_handle(CloseableUVHandle* handle) noexcept
  {
    if (not handle or handle->active_index >= m_ActiveHandles.size())
      return nullptr;
    const size_t idx = handle->active_index;
    if (m_ActiveHandles[idx].get() != handle)
      return nullptr;
    auto keep = std::move(m_ActiveHandles[idx]);
    keep->active_index = CloseableUVHandle::InvalidIndex;
    if (idx + 1 < m_ActiveHandles.size())
    {
      m_ActiveHandles[idx] = std::move(m_ActiveHandles.back());
      m_ActiveHandles[idx]->active_index = idx;
    }
    m_ActiveHandles.pop_back();
    return keep;
  }

  void
  Loop::close_tracked_handles()
  {
    if (m_ConnectionPool)
      m_ConnectionPool->CloseAll();
    auto udp_handles = std::exchange(m_UDPHandles, {});
    for (auto& weak : udp_handles)
    {
      if (auto udp = weak.lock())
        udp->close();
    }
    auto wakers = std::exchange(m_Wakers, {});
    for (auto& weak : wakers)
    {
      if (auto w = weak.lock())
        w->Stop();
    }
    auto repeaters = std::exchange(m_Repeaters, {});
    for (auto& weak : repeaters)
    {
      if (auto r = weak.lock())
        r->stop();
    }
    auto pollers = std::exchange(m_Pollers, {});
    for (auto& weak : pollers)
    {
      if (auto p = weak.lock())
        p->close();
    }
    auto tickers = std::exchange(m_tickers, {});
    for (auto& weak : tickers)
    {
      if (auto t = weak.lock())
        t->stop();
    }
  }

  void
  Loop::close_loop_handles()
  {
    if (m_Check)
    {
      m_Check->data = nullptr;
      auto* h = reinterpret_cast<::uv_handle_t*>(m_Check.get());
      if (not ::uv_is_closing(h))
      {
        ::uv_check_stop(m_Check.get());
        ::uv_close(h, nullptr);
      }
    }
    if (m_WakeUp)
    {
      m_WakeUp->data = nullptr;
      auto* h = reinterpret_cast<::uv_handle_t*>(m_WakeUp.get());
      if (not ::uv_is_closing(h))
        ::uv_close(h, nullptr);
    }
    if (m_Impl)
    {
      ::uv_walk(
          m_Impl.get(),
          [](::uv_handle_t* handle, void*) {
            if (::uv_is_closing(handle) or handle->data == nullptr)
              return;
            static_cast<CloseableUVHandle*>(handle->data)->close_cb(handle);
          },
          nullptr);
    }
  }

  void
  Loop::shutdown_loop_impl()
  {
    if (not m_Impl)
      return;
    auto has_closing_handles = [](::uv_loop_t* loop) {
      bool closing = false;
      ::uv_walk(
          loop,
          [](::uv_handle_t* h, void* arg) {
            if (::uv_is_closing(h))
              *static_cast<bool*>(arg) = true;
          },
          &closing);
      return closing;
    };
    close_tracked_handles();
    close_loop_handles();
    while (has_closing_handles(m_Impl.get()))
    {
      ::uv_run(m_Impl.get(), UV_RUN_NOWAIT);
      close_tracked_handles();
      close_loop_handles();
    }
    if (auto err = ::uv_loop_close(m_Impl.get()); err != 0)
    {
      auto* leaked = m_Impl.release();
      leaked->data = nullptr;
      log::error(
          logcat,
          "uv_loop_close() failed ({}); keeping loop {} allocated to avoid UAF",
          ::uv_strerror(err),
          fmt::ptr(leaked));
      m_Check.reset();
      m_WakeUp.reset();
      return;
    }
    m_Impl->data = nullptr;
    m_Check.reset();
    m_WakeUp.reset();
    m_Impl.reset();
  }

  void
  Loop::stop()
  {
    if (not m_Run.load(std::memory_order_acquire))
      return;

    if (not inEventLoop())
    {
      m_StopRequested.store(true, std::memory_order_seq_cst);
      wakeup();
      return;
    }

    if (not m_Run.exchange(false, std::memory_order_acq_rel))
      return;

    log::info(logcat, "stopping event loop");
    m_WakeupState.fetch_or(WakeupClosingBit, std::memory_order_acq_rel);
    while ((m_WakeupState.load(std::memory_order_acquire) & ~WakeupClosingBit) != 0)
      std::this_thread::yield();

    close_tracked_handles();

    if (m_Impl)
    {
      close_loop_handles();

      log::debug(logcat, "Closed all handles, stopping the loop");
      ::uv_stop(m_Impl.get());
    }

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
  }

  std::shared_ptr<EventLoopTicker>
  Loop::make_ticker()
  {
    if (not running())
      throw std::runtime_error{"make_ticker failed: libuv loop is closed"};
    if (not inEventLoop())
      throw std::logic_error{"make_ticker failed: must be called on event loop thread"};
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
        // Copy reference to the stack before publishing `h`; the event loop may
        // resume and destroy the coroutine frame (and this awaiter) immediately.
        auto& loop = self;
        if (loop.m_EventLoopThreadID.load(std::memory_order_acquire) == std::thread::id{})
        {
          if (loop.m_LogicCalls.tryPushBack(std::move(h)) != thread::QueueReturn::Success)
            return false;
          loop.wakeup();
          return true;
        }

        if (loop.inEventLoop() and loop.m_LogicCalls.full())
        {
          loop.FlushLogic();
        }
        if (loop.m_LogicCalls.tryPushBack(std::move(h)) != thread::QueueReturn::Success)
          return false;
        loop.wakeup();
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
    reset_handle(1);
    m_Loop.track_udp(weak_from_this());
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
    auto state = m_CloseState;
    while (true)
    {
      auto cur = state->load(std::memory_order_acquire);
      if (cur == CloseState::Closed)
        return;
      if (cur == CloseState::Closing)
      {
        state->wait(CloseState::Closing, std::memory_order_acquire);
        return;
      }
      if (state->compare_exchange_weak(
              cur, CloseState::Closing, std::memory_order_acq_rel, std::memory_order_acquire))
        break;
    }

    m_Closed.store(true, std::memory_order_seq_cst);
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
    {
      auto done = std::make_shared<runtime::CompletionFuture>();
      m_CloseWaiter.store(done, std::memory_order_seq_cst);
      if (m_ActiveFDUsers.load(std::memory_order_seq_cst) > 0)
        done->wait();
      m_CloseWaiter.store(nullptr, std::memory_order_release);
    }
    if (const int fd = m_FD.exchange(-1, std::memory_order_acq_rel); fd >= 0)
      ::close(fd);
    if (m_RecvWakeup)
      m_RecvWakeup->Stop();
    if (m_SendWakeup)
      m_SendWakeup->Stop();
    resume_recv_waiter(false);
    log::debug(logcat, "UDPHandle close(): m_FD closed");

    state->store(CloseState::Closed, std::memory_order_release);
    state->notify_all();
  }

  UDPHandle::~UDPHandle()
  {
    close();
  }

  std::shared_ptr<llarp::EventLoopWakeup>
  Loop::make_waker()
  {
    auto waker = std::make_shared<UVWakeup>(*this);
    waker->init();
    m_Wakers.emplace_back(waker);
    return std::static_pointer_cast<llarp::EventLoopWakeup>(std::move(waker));
  }

  std::shared_ptr<EventLoopRepeater>
  Loop::make_repeater()
  {
    auto repeater = std::make_shared<UVRepeater>(*this);
    repeater->init();
    m_Repeaters.emplace_back(repeater);
    return std::static_pointer_cast<EventLoopRepeater>(std::move(repeater));
  }

  bool
  Loop::inEventLoop() const
  {
    const auto tid = m_EventLoopThreadID.load(std::memory_order_seq_cst);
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

  class Poller final : public EventLoopPoller, public std::enable_shared_from_this<Poller>
  {
    struct Waiter
    {
      static constexpr uint8_t Waiting = 0;
      static constexpr uint8_t ClaimedBySuspend = 1;
      static constexpr uint8_t ClaimedByNotifier = 2;

      std::atomic<uint8_t> state{Waiting};
      std::coroutine_handle<> handle{};
      bool ok = false;
    };

    using PollBox = HandleBox<::uv_poll_t, Poller>;

    Loop& m_Loop;
    util::AtomicSharedPtr<PollBox> m_Poll;
    std::atomic<bool> m_Closing{false};
    std::atomic<bool> m_Readable{false};
    util::AtomicSharedPtr<Waiter> m_Waiter;

    static void
    OnPollCb(::uv_poll_t* h, int status, int /*events*/)
    {
      auto* box = PollBox::from_handle(reinterpret_cast<::uv_handle_t*>(h));
      if (not box)
        return;
      auto self = box->owner.lock();
      if (not self)
        return;
      if (status < 0)
      {
        if (status == UV_EBADF)
          self->close();
        return;
      }
      if (self->m_Closing.load(std::memory_order_seq_cst))
        return;
      self->m_Loop.mark_io_cycle();
      if (not self->ResumeWaiter(true, true))
        self->m_Readable.store(true, std::memory_order_seq_cst);
    }

    bool
    ResumeWaiter(bool ok, bool clear_readable = false)
    {
      if (auto w = m_Waiter.exchange(nullptr, std::memory_order_seq_cst))
      {
        uint8_t expected = Waiter::Waiting;
        if (w->state.compare_exchange_strong(
                expected, Waiter::ClaimedByNotifier, std::memory_order_acq_rel))
        {
          if (clear_readable)
            m_Readable.store(false, std::memory_order_release);
          w->ok = ok;
          w->handle.resume();
          return true;
        }
      }
      return false;
    }

    void
    close_impl(bool in_dtor)
    {
      if (m_Closing.exchange(true, std::memory_order_seq_cst))
        return;
      if (auto h = m_Poll.exchange(nullptr, std::memory_order_acq_rel))
        close_uv_box(m_Loop, std::move(h), true);
      if (m_Loop.inEventLoop())
      {
        (void)ResumeWaiter(false);
        return;
      }
      if (not in_dtor and m_Loop.running())
      {
        auto weak = weak_from_this();
        m_Loop.spawn([](Loop& l, std::weak_ptr<Poller> w) -> runtime::Task<void> {
          co_await l.schedule_soon();
          if (not l.inEventLoop())
            co_return;
          if (auto self = w.lock())
            (void)self->ResumeWaiter(false);
        }(m_Loop, std::move(weak)));
      }
    }

   public:
    Poller(Loop& loop, int fd) : m_Loop{loop}
    {
      m_Poll.store(
          PollBox::Create(loop, "uv_poll_init", &::uv_poll_init, fd), std::memory_order_release);
    }

    void
    init()
    {
      auto box = m_Poll.load(std::memory_order_acquire);
      if (not box)
        return;
      box->owner = weak_from_this();
      if (auto err = ::uv_poll_start(&box->handle, UV_READABLE, &OnPollCb); err != 0)
        close();
    }

    void
    OnHandleClosed()
    {
      m_Closing.store(true, std::memory_order_seq_cst);
      m_Poll.store(nullptr, std::memory_order_release);
      (void)ResumeWaiter(false);
    }

    ~Poller() override
    {
      close_impl(true);
    }

    runtime::Task<bool>
    Wait() override
    {
      auto self = shared_from_this();
      if (self->m_Closing.load(std::memory_order_seq_cst)
          or not self->m_Poll.load(std::memory_order_acquire))
        co_return false;
      if (self->m_Readable.exchange(false, std::memory_order_seq_cst))
        co_return true;

      struct Awaiter
      {
        std::shared_ptr<Poller> self;
        std::shared_ptr<Waiter> waiter = std::make_shared<Waiter>();

        bool
        await_ready() const noexcept
        {
          return false;
        }

        bool
        await_suspend(std::coroutine_handle<> h) noexcept
        {
          auto s = self;
          auto w = waiter;
          w->handle = h;
          s->m_Waiter.store(w, std::memory_order_seq_cst);
          if (s->m_Closing.load(std::memory_order_seq_cst)
              or not s->m_Poll.load(std::memory_order_acquire))
          {
            uint8_t expected = Waiter::Waiting;
            if (w->state.compare_exchange_strong(
                    expected, Waiter::ClaimedBySuspend, std::memory_order_acq_rel))
            {
              w->ok = false;
              w->handle = {};
              return false;
            }
            return true;
          }
          if (s->m_Readable.exchange(false, std::memory_order_seq_cst))
          {
            uint8_t expected = Waiter::Waiting;
            if (w->state.compare_exchange_strong(
                    expected, Waiter::ClaimedBySuspend, std::memory_order_acq_rel))
            {
              w->ok = true;
              w->handle = {};
              return false;
            }
            s->m_Readable.store(true, std::memory_order_seq_cst);
            return true;
          }
          return true;
        }

        bool
        await_resume() const noexcept
        {
          return waiter->ok;
        }
      };

      co_return co_await Awaiter{.self = std::move(self)};
    }

    void
    close() override
    {
      auto self = weak_from_this().lock();
      close_impl(false);
    }
  };

  std::shared_ptr<EventLoopPoller>
  Loop::add_poller(int fd)
  {
    auto poller = std::make_shared<Poller>(*this, fd);
    poller->init();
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
