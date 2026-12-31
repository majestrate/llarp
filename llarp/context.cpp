#include <llarp/util/alloc.h>
#include <llarp.hpp>
#include <llarp/constants/version.hpp>
#include <llarp/constants/evloop.hpp>

#include <llarp/config/config.hpp>
#include <llarp/crypto/crypto_libsodium.hpp>
#include <llarp/dht/context.hpp>
#include <llarp/ev/ev.hpp>
#include <llarp/vpn/platform.hpp>
#include <memory>
#include <llarp/nodedb.hpp>
#include <llarp/router/router.hpp>
#include <llarp/service/context.hpp>
#include <llarp/util/atomic_shared_ptr.hpp>
#include <llarp/util/logging.hpp>

#include <llarp/util/service_manager.hpp>

#include <CLI/App.hpp>
#include <CLI/Formatter.hpp>
#include <CLI/Config.hpp>

#include <atomic>
#include <csignal>
#include <mutex>
#include <stdexcept>
#include <unordered_map>
#include <utility>

#if (__FreeBSD__) || (__OpenBSD__) || (__NetBSD__)
#include <pthread_np.h>
#endif

namespace llarp
{
  static auto logcat = llarp::log::Cat("llarp-context");

  namespace
  {
    struct ContextSync
    {
      static constexpr uint32_t ClosingBit = 1u << 31u;

      std::atomic<uint32_t> state{0};
      std::atomic<bool> stopping{false};
      std::atomic<bool> closed{false};
      std::atomic<Context*> self{nullptr};
      util::AtomicSharedPtr<EventLoop> loop;
      util::AtomicSharedPtr<AbstractRouter> router;

      std::mutex waiter_mutex;
      std::shared_ptr<std::promise<void>> close_waiter;
      std::shared_future<void> close_future;
      bool loop_exited{false};
      bool waiter_signaled{false};

      struct UserGuard
      {
        std::shared_ptr<ContextSync> sync;
        Context* ctx{nullptr};

        UserGuard() = default;
        UserGuard(std::shared_ptr<ContextSync> s, Context* c) : sync{std::move(s)}, ctx{c}
        {}
        UserGuard(const UserGuard&) = delete;
        UserGuard&
        operator=(const UserGuard&) = delete;
        UserGuard(UserGuard&& other) noexcept
            : sync{std::move(other.sync)}, ctx{std::exchange(other.ctx, nullptr)}
        {}
        UserGuard&
        operator=(UserGuard&& other) noexcept
        {
          if (this != &other)
          {
            release();
            sync = std::move(other.sync);
            ctx = std::exchange(other.ctx, nullptr);
          }
          return *this;
        }

        ~UserGuard()
        {
          release();
        }

        explicit
        operator bool() const noexcept
        {
          return ctx != nullptr;
        }

       private:
        void
        release() noexcept
        {
          if (sync)
          {
            if (sync->state.fetch_sub(1, std::memory_order_acq_rel) == (ClosingBit | 1u))
              sync->state.notify_all();
            sync.reset();
            ctx = nullptr;
          }
        }
      };

      void
      signal_waiter()
      {
        std::scoped_lock lock{waiter_mutex};
        loop_exited = true;
        if (close_waiter and not waiter_signaled)
        {
          waiter_signaled = true;
          close_waiter->set_value();
        }
      }

      void
      begin_close()
      {
        state.fetch_or(ClosingBit, std::memory_order_acq_rel);
        uint32_t cur = state.load(std::memory_order_acquire);
        while ((cur & ~ClosingBit) != 0)
        {
          state.wait(cur, std::memory_order_acquire);
          cur = state.load(std::memory_order_acquire);
        }
        self.store(nullptr, std::memory_order_release);
        closed.store(true, std::memory_order_release);
        router.store(nullptr, std::memory_order_release);
        loop.store(nullptr, std::memory_order_release);
      }
    };

    std::mutex g_sync_mutex;
    std::unordered_map<const Context*, std::shared_ptr<ContextSync>> g_sync_map;

    std::shared_ptr<ContextSync>
    register_context_sync(Context* ctx)
    {
      auto sync = std::make_shared<ContextSync>();
      sync->self.store(ctx, std::memory_order_release);
      std::scoped_lock lock{g_sync_mutex};
      g_sync_map[ctx] = sync;
      return sync;
    }

    std::shared_ptr<ContextSync>
    get_context_sync(const Context* ctx)
    {
      std::scoped_lock lock{g_sync_mutex};
      if (auto it = g_sync_map.find(ctx); it != g_sync_map.end())
        return it->second;
      return nullptr;
    }

    void
    erase_context_sync(const Context* ctx)
    {
      std::scoped_lock lock{g_sync_mutex};
      g_sync_map.erase(ctx);
    }

    ContextSync::UserGuard
    acquire_context_user(const std::shared_ptr<ContextSync>& sync)
    {
      if (not sync)
        return {};
      uint32_t cur = sync->state.load(std::memory_order_acquire);
      while ((cur & ContextSync::ClosingBit) == 0)
      {
        if (sync->state.compare_exchange_weak(
                cur, cur + 1, std::memory_order_acq_rel, std::memory_order_acquire))
        {
          Context* c = sync->self.load(std::memory_order_acquire);
          if (c == nullptr)
          {
            if (sync->state.fetch_sub(1, std::memory_order_acq_rel)
                == (ContextSync::ClosingBit | 1u))
              sync->state.notify_all();
            return {};
          }
          return ContextSync::UserGuard{sync, c};
        }
      }
      return {};
    }

    std::shared_ptr<AbstractRouter>
    load_router_safe(const Context* ctx)
    {
      auto sync = get_context_sync(ctx);
      if (not sync)
        return nullptr;
      if (auto r = sync->router.load(std::memory_order_acquire))
        return r;
      if (auto guard = acquire_context_user(sync))
        return guard.ctx->router;
      return nullptr;
    }
  }  // namespace

  void
  Context::Configure(std::shared_ptr<Config> conf)
  {
    if (nullptr != config.get())
      throw std::runtime_error("Config already exists");

    config = std::move(conf);
  }

  bool
  Context::IsUp() const
  {
    auto r = load_router_safe(this);
    return r && r->IsRunning();
  }

  bool
  Context::LooksAlive() const
  {
    auto r = load_router_safe(this);
    return r && r->LooksAlive();
  }

  void
  Context::Setup(const RuntimeOptions& opts)
  {
    /// Call one of the Configure() methods before calling Setup()
    if (not config)
      throw std::runtime_error("Cannot call Setup() on context without a Config");

    if (opts.showBanner)
      llarp::log::info(logcat, "{} {}", llarp::VERSION_FULL, llarp::RELEASE_MOTTO);

    if (!loop)
    {
      auto jobQueueSize = std::max(event_loop_queue_size, config->router.m_JobQueueSize);
      loop = EventLoop::create(config->router.num_worker_threads(), jobQueueSize);
    }

    crypto = std::make_shared<sodium::CryptoLibSodium>();
    cryptoManager = std::make_shared<CryptoManager>(crypto.get());

    router = makeRouter(loop);

    nodedb = makeNodeDB();

    if (!router->Configure(config, opts.isSNode, nodedb))
      throw std::runtime_error("Failed to configure router");

    if (auto sync = get_context_sync(this))
    {
      sync->loop.store(loop, std::memory_order_release);
      sync->router.store(router, std::memory_order_release);
    }
  }

  std::shared_ptr<NodeDB>
  Context::makeNodeDB()
  {
    fs::path root = config->router.data_dir_file(nodedb_dirname);
    auto& diskActor = router->diskActor();
    return std::make_shared<NodeDB>(root, diskActor);
  }

  std::shared_ptr<AbstractRouter>
  Context::makeRouter(const EventLoop_ptr& loop)
  {
    return std::static_pointer_cast<AbstractRouter>(
        std::make_shared<Router>(loop, makeVPNPlatform()));
  }

  std::shared_ptr<vpn::Platform>
  Context::makeVPNPlatform()
  {
    auto plat = vpn::MakeNativePlatform(this);
    if (plat == nullptr)
      throw std::runtime_error("vpn platform not supported");
    return plat;
  }

  int
  Context::Run(const RuntimeOptions&)
  {
    if (router == nullptr)
    {
      // we are not set up so we should die
      llarp::log::error(logcat, "cannot run non configured context");
      return 1;
    }

    if (not router->Run())
    {
      Close();
      return 2;
    }

    if (auto sync = get_context_sync(this))
    {
      sync->loop.store(loop, std::memory_order_release);
      sync->router.store(router, std::memory_order_release);
    }

    // run net io thread
    llarp::log::info(logcat, "running mainloop");

    loop->run();
    if (auto sync = get_context_sync(this))
      sync->signal_waiter();
    if (closeWaiter)
    {
      closeWaiter->set_value();
    }
    Close();
    return 0;
  }

  void
  Context::CloseAsync()
  {
    auto sync = get_context_sync(this);
    if (not sync)
      return;

    /// already closing
    bool expected = false;
    if (not sync->stopping.compare_exchange_strong(
            expected, true, std::memory_order_acq_rel, std::memory_order_acquire))
      return;

    // Publish the close waiter before spawning the stop coroutine so Run() cannot
    // observe a null waiter if the loop exits synchronously.
    bool already_exited = false;
    {
      std::scoped_lock lock{sync->waiter_mutex};
      sync->close_waiter = std::make_shared<std::promise<void>>();
      sync->close_future = sync->close_waiter->get_future().share();
      if (sync->loop_exited)
      {
        already_exited = true;
        sync->waiter_signaled = true;
        sync->close_waiter->set_value();
      }
    }
    if (already_exited)
      return;

    auto ev = sync->loop.load(std::memory_order_acquire);
    if (not ev)
    {
      if (auto guard = acquire_context_user(sync))
      {
        ev = guard.ctx->loop;
        if (ev)
          sync->loop.store(ev, std::memory_order_release);
      }
    }
    if (not ev)
    {
      sync->signal_waiter();
      return;
    }

    ev->spawn([](EventLoop_ptr l, std::shared_ptr<ContextSync> s) -> runtime::Task<void> {
      co_await l->schedule();
      if (auto guard = acquire_context_user(s))
        guard.ctx->HandleSignal(SIGTERM);
    }(std::move(ev), std::move(sync)));
  }

  bool
  Context::IsStopping() const
  {
    auto sync = get_context_sync(this);
    return (sync and sync->stopping.load(std::memory_order_acquire))
        or static_cast<bool>(closeWaiter);
  }

  void
  Context::Wait()
  {
    if (auto sync = get_context_sync(this))
    {
      std::shared_future<void> ftr;
      {
        std::scoped_lock lock{sync->waiter_mutex};
        ftr = sync->close_future;
      }
      if (ftr.valid())
      {
        ftr.wait();
        std::scoped_lock lock{sync->waiter_mutex};
        if (sync->waiter_signaled)
        {
          sync->close_waiter.reset();
          sync->close_future = {};
        }
      }
    }
    if (closeWaiter)
    {
      closeWaiter->get_future().wait();
      closeWaiter.reset();
    }
  }

  void
  Context::HandleSignal(int sig)
  {
    llarp::log::debug(logcat, "Handling signal {}", sig);
    if (sig == SIGINT || sig == SIGTERM)
    {
      SigINT();
    }
    if (sig == SIGUSR1)
    {
      if (auto r = load_router_safe(this); r and not r->IsServiceNode())
      {
        llarp::log::info(logcat, "SIGUSR1: resetting network state");
        r->Thaw();
      }
    }
    if (sig == SIGHUP)
    {
      Reload();
    }
  }

  void
  Context::Reload()
  {}

  void
  Context::SigINT()
  {
    if (auto r = load_router_safe(this))
    {
      llarp::log::debug(logcat, "Handling SIGINT");
      /// async stop router on sigint
      r->Stop();
    }
  }

  void
  Context::Close()
  {
    if (auto sync = get_context_sync(this))
    {
      sync->signal_waiter();
      sync->begin_close();
    }

    llarp::log::debug(logcat, "free config");
    config.reset();

    llarp::log::debug(logcat, "free nodedb");
    nodedb.reset();

    llarp::log::debug(logcat, "free router");
    router.reset();

    llarp::log::debug(logcat, "free loop");
    loop.reset();

    erase_context_sync(this);
  }

  Context::Context()
  {
    register_context_sync(this);
    // service_manager is a global and context isnt
    llarp::sys::service_manager->give_context(this);
  }

  Context::~Context()
  {
    Close();
  }

}  // namespace llarp
