#include <llarp/util/alloc.h>
#include <llarp/config/config.hpp>  // for ensure_config
#include <llarp/constants/version.hpp>
#include <llarp.hpp>
#include <llarp/util/exceptions.hpp>
#include <llarp/util/fs.hpp>
#include <llarp/util/str.hpp>

#include <llarp/runtime/completion_promise.hpp>
#include <llarp/util/atomic_shared_ptr.hpp>
#include <llarp/util/service_manager.hpp>

#include <csignal>

#include <atomic>
#include <chrono>
#include <string>
#include <iostream>
#include <thread>
#include <future>

#include <CLI/App.hpp>
#include <CLI/Formatter.hpp>
#include <CLI/Config.hpp>

namespace
{
  struct command_line_options
  {
    // bool options
    bool help = false;
    bool version = false;
    bool generate = false;
    bool router = false;
    bool config = false;
    bool configOnly = false;
    bool overwrite = false;

    // string options
    // TODO: change this to use a std::filesystem::path once we stop using ghc::filesystem on some
    // platforms
    std::string configPath;
  };

  // operational function definitions
  int
  lokinet_main(int, char**);
  void
  handle_signal(int sig);
  static void
  run_main_context(
      std::shared_ptr<llarp::Context> context,
      std::optional<fs::path> confFile,
      const llarp::RuntimeOptions opts);

  // variable declarations
  static auto logcat = llarp::log::Cat("main");
  static auto deadlock_cat = llarp::log::Cat("deadlock");
  std::promise<int> exit_code;
  std::atomic<bool> ctx_open{false};
  llarp::util::AtomicSharedPtr<llarp::EventLoop> active_loop;
  llarp::util::AtomicSharedPtr<llarp::runtime::CompletionFuture> ctx_reader_done;

  struct CtxReadGuard
  {
    llarp::runtime::CompletionPromise promise{nullptr};
    bool acquired{false};

    CtxReadGuard()
    {
      if (not ctx_open.load(std::memory_order_acquire))
        return;
      auto ftr = std::make_shared<llarp::runtime::CompletionFuture>();
      promise = llarp::runtime::CompletionPromise{ftr};
      ctx_reader_done.store(std::move(ftr), std::memory_order_seq_cst);
      if (not ctx_open.load(std::memory_order_seq_cst))
      {
        promise.finish();
        ctx_reader_done.store(nullptr, std::memory_order_release);
        return;
      }
      acquired = true;
    }

    CtxReadGuard(const CtxReadGuard&) = delete;
    CtxReadGuard&
    operator=(const CtxReadGuard&) = delete;

    ~CtxReadGuard() noexcept
    {
      if (not acquired)
        return;
      promise.finish();
      ctx_reader_done.store(nullptr, std::memory_order_release);
    }

    explicit
    operator bool() const noexcept
    {
      return acquired;
    }
  };

  void
  close_ctx_gate() noexcept
  {
    ctx_open.store(false, std::memory_order_seq_cst);
    if (auto ftr = ctx_reader_done.exchange(nullptr, std::memory_order_seq_cst))
      (void)ftr->wait();
    active_loop.store(nullptr, std::memory_order_release);
  }

  constexpr uint32_t SIG_BIT_INT = 1u << 0u;
  constexpr uint32_t SIG_BIT_TERM = 1u << 1u;
  constexpr uint32_t SIG_BIT_HUP = 1u << 2u;
  constexpr uint32_t SIG_BIT_USR1 = 1u << 3u;
  std::atomic<uint32_t> pending_signals{0};
  static_assert(std::atomic<uint32_t>::is_always_lock_free);

  llarp::runtime::Task<void>
  handle_signal_async(std::shared_ptr<llarp::Context> context, llarp::EventLoop_ptr loop, int sig)
  {
    if (not context or not loop)
      co_return;
    co_await loop->schedule();
    context->HandleSignal(sig);
  }

  // Async-signal-safe handler: only records the signal bit atomically.
  void
  handle_signal(int sig)
  {
    uint32_t bit = 0;
    if (sig == SIGINT)
      bit = SIG_BIT_INT;
    else if (sig == SIGTERM)
      bit = SIG_BIT_TERM;
    else if (sig == SIGHUP)
      bit = SIG_BIT_HUP;
    else if (sig == SIGUSR1)
      bit = SIG_BIT_USR1;
    if (bit != 0)
      pending_signals.fetch_or(bit, std::memory_order_relaxed);
  }

  void
  dispatch_pending_signals(const std::shared_ptr<llarp::Context>& context)
  {
    const uint32_t sigs = pending_signals.exchange(0, std::memory_order_acq_rel);
    if (sigs == 0)
      return;
    const auto dispatch_one = [&](uint32_t bit, int sig) {
      if ((sigs & bit) == 0)
        return;
      llarp::log::info(logcat, "Handling signal {}", sig);
      CtxReadGuard guard;
      if (guard and context)
      {
        if (auto loop = active_loop.load(std::memory_order_acquire))
        {
          loop->spawn(handle_signal_async(context, loop, sig));
          return;
        }
      }
      std::cerr << "Received signal " << sig << ", but have no context yet. Ignoring!" << std::endl;
    };
    dispatch_one(SIG_BIT_INT, SIGINT);
    dispatch_one(SIG_BIT_TERM, SIGTERM);
    dispatch_one(SIG_BIT_HUP, SIGHUP);
    dispatch_one(SIG_BIT_USR1, SIGUSR1);
  }

  int
  llarp_main(int argc, char** argv)
  {
    llarp::RuntimeOptions opts;
    opts.showBanner = false;

    CLI::App cli{
        "LLARP is a free, open source, private, decentralized "
        "IP "
        "based onion routing network",
        "llarpd"};
    command_line_options options{};

    // flags: boolean values in command_line_options struct
    cli.add_flag("--version", options.version, "llarpd version");
    cli.add_flag("-g,--generate", options.generate, "Generate default configuration and exit");
    cli.add_flag(
        "-r,--router", options.router, "Run llarpd in routing mode instead of client-only mode");
    cli.add_flag("-f,--force", options.overwrite, "Force writing config even if file exists");

    // options: string
    cli.add_option("config,--config", options.configPath, "Path to config.ini configuration file")
        ->capture_default_str();

    try
    {
      cli.parse(argc, argv);
    }
    catch (const CLI::ParseError& e)
    {
      return cli.exit(e);
    }

    std::optional<fs::path> configFile;

    try
    {
      if (options.version)
      {
        std::cout << llarp::VERSION_FULL << std::endl;
        return 0;
      }

      opts.isSNode = options.router;

      if (options.generate)
      {
        options.configOnly = true;
      }

      if (not options.configPath.empty())
      {
        configFile = options.configPath;
      }
    }
    catch (const CLI::OptionNotFound& e)
    {
      cli.exit(e);
    }
    catch (const CLI::Error& e)
    {
      cli.exit(e);
    };

    if (configFile.has_value())
    {
      // when we have an explicit filepath
      fs::path basedir = configFile->parent_path();
      if (options.configOnly)
      {
        try
        {
          llarp::ensureConfig(basedir, *configFile, options.overwrite, opts.isSNode);
        }
        catch (std::exception& ex)
        {
          llarp::log::error(logcat, "cannot generate config at {}: {}", *configFile, ex.what());
          return 1;
        }
      }
      else
      {
        try
        {
          if (!fs::exists(*configFile))
          {
            llarp::log::error(logcat, "Config file not found: {}", *configFile);
            return 1;
          }
        }
        catch (std::exception& ex)
        {
          llarp::log::error(logcat, "cannot check if {} exists: {}", *configFile, ex.what());
          return 1;
        }
      }
    }
    else
    {
      try
      {
        llarp::ensureConfig(
            llarp::GetDefaultDataDir(),
            llarp::GetDefaultConfigPath(),
            options.overwrite,
            opts.isSNode);
      }
      catch (std::exception& ex)
      {
        llarp::log::error(logcat, "cannot ensure config: {}", ex.what());
        return 1;
      }
      configFile = llarp::GetDefaultConfigPath();
    }

    if (options.configOnly)
      return 0;

    auto context = std::make_shared<llarp::Context>();
    std::thread main_thread{
        [context, configFile, opts] { run_main_context(context, configFile, opts); }};
    auto ftr = exit_code.get_future();
    llarp::util::SetThreadName("llarp-waiter");
    auto last_liveness_check = std::chrono::steady_clock::now();
    do
    {
      dispatch_pending_signals(context);
      const auto now = std::chrono::steady_clock::now();
      if (now - last_liveness_check >= std::chrono::seconds(1))
      {
        last_liveness_check = now;
        // do periodic non lokinet related tasks here
        CtxReadGuard guard;
        if (guard and context->IsUp() and not context->LooksAlive())
        {
          auto deadlock_cat = llarp::log::Cat("deadlock");
          for (const auto& wtf :
               {"you have been visited by the mascott of the deadlocked router.",
                "⠄⠄⠄⠄⠄⠄⠄⠄⠄⠄⠄⠄⠄⠄⠄⣀⣴⣾⣿⣿⣿⣿⣿⣿⣿⣿⣿⣷⣄⠄⠄⠄⠄",
                "⠄⠄⠄⠄⠄⢀⣀⣀⡀⠄⠄⠄⡠⢲⣾⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣷⡀⠄⠄",
                "⠄⠄⠄⠔⣈⣀⠄⢔⡒⠳⡴⠊⠄⠸⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⡿⠿⣿⣿⣧⠄⠄",
                "⠄⢜⡴⢑⠖⠊⢐⣤⠞⣩⡇⠄⠄⠄⠙⢿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣆⠄⠝⠛⠋⠐",
                "⢸⠏⣷⠈⠄⣱⠃⠄⢠⠃⠐⡀⠄⠄⠄⠄⠙⠻⢿⣿⣿⣿⣿⣿⣿⣿⡿⠛⠸⠄⠄⠄⠄",
                "⠈⣅⠞⢁⣿⢸⠘⡄⡆⠄⠄⠈⠢⡀⠄⠄⠄⠄⠄⠄⠉⠙⠛⠛⠛⠉⠉⡀⠄⠡⢀⠄⣀",
                "⠄⠙⡎⣹⢸⠄⠆⢘⠁⠄⠄⠄⢸⠈⠢⢄⡀⠄⠄⠄⠄⠄⠄⠄⠄⠄⠄⠃⠄⠄⠄⠄⠄",
                "⠄⠄⠑⢿⠈⢆⠘⢼⠄⠄⠄⠄⠸⢐⢾⠄⡘⡏⠲⠆⠠⣤⢤⢤⡤⠄⣖⡇⠄⠄⠄⠄⠄",
                "⣴⣶⣿⣿⣣⣈⣢⣸⠄⠄⠄⠄⡾⣷⣾⣮⣤⡏⠁⠘⠊⢠⣷⣾⡛⡟⠈⠄⠄⠄⠄⠄⠄",
                "⣿⣿⣿⣿⣿⠉⠒⢽⠄⠄⠄⠄⡇⣿⣟⣿⡇⠄⠄⠄⠄⢸⣻⡿⡇⡇⠄⠄⠄⠄⠄⠄⠄",
                "⠻⣿⣿⣿⣿⣄⠰⢼⠄⠄⠄⡄⠁⢻⣍⣯⠃⠄⠄⠄⠄⠈⢿⣻⠃⠈⡆⡄⠄⠄⠄⠄⠄",
                "⠄⠙⠿⠿⠛⣿⣶⣤⡇⠄⠄⢣⠄⠄⠈⠄⢠⠂⠄⠁⠄⡀⠄⠄⣀⠔⢁⠃⠄⠄⠄⠄⠄",
                "⠄⠄⠄⠄⠄⣿⣿⣿⣿⣾⠢⣖⣶⣦⣤⣤⣬⣤⣤⣤⣴⣶⣶⡏⠠⢃⠌⠄⠄⠄⠄⠄⠄",
                "⠄⠄⠄⠄⠄⠿⠿⠟⠛⡹⠉⠛⠛⠿⠿⣿⣿⣿⣿⣿⡿⠂⠄⠄⠄⠄⠄⠄⠄⠄⠄⠄⠄",
                "⠠⠤⠤⠄⠄⣀⠄⠄⠄⠑⠠⣤⣀⣀⣀⡘⣿⠿⠙⠻⡍⢀⡈⠂⠄⠄⠄⠄⠄⠄⠄⠄⠄",
                "⠄⠄⠄⠄⠄⠄⠑⠠⣠⣴⣾⣿⣿⣿⣿⣿⣿⣇⠉⠄⠻⣿⣷⣄⡀⠄⠄⠄⠄⠄⠄⠄⠄",
                "file a bug report now or be cursed with this "
                "annoying image in your syslog for all time."})
          {
            llarp::log::error(deadlock_cat, "{}", std::string_view{wtf});
          }
          llarp::sys::service_manager->failed();
          std::abort();
        }
      }
    } while (ftr.wait_for(std::chrono::milliseconds(50)) != std::future_status::ready);

    main_thread.join();

    int code = 0;

    try
    {
      code = ftr.get();
    }
    catch (const std::exception& e)
    {
      std::cerr << "main thread threw exception: " << e.what() << std::endl;
      code = 1;
    }
    catch (...)
    {
      std::cerr << "main thread threw non-standard exception" << std::endl;
      code = 2;
    }
    llarp::sys::service_manager->stopped();
    close_ctx_gate();
    context.reset();
    return code;
  }

  // this sets up, configures and runs the main context
  static void
  run_main_context(
      std::shared_ptr<llarp::Context> context,
      std::optional<fs::path> confFile,
      const llarp::RuntimeOptions opts)
  {
    llarp::util::SetThreadName("llarp-state");
    llarp::log::info(logcat, "starting up {} {}", llarp::VERSION_FULL, llarp::RELEASE_MOTTO);
    try
    {
      std::shared_ptr<llarp::Config> conf;
      if (confFile)
      {
        llarp::log::info(logcat, "Using config file: {}", *confFile);
        conf = std::make_shared<llarp::Config>(confFile->parent_path());
      }
      else
      {
        conf = std::make_shared<llarp::Config>(llarp::GetDefaultDataDir());
      }
      if (not conf->Load(confFile, opts.isSNode))
      {
        llarp::log::error(logcat, "failed to parse configuration");
        exit_code.set_value(1);
        return;
      }

      // change cwd to dataDir to support relative paths in config
      fs::current_path(conf->router.m_dataDir);

      context->Configure(std::move(conf));

      signal(SIGINT, handle_signal);
      signal(SIGTERM, handle_signal);

      signal(SIGHUP, handle_signal);
      signal(SIGUSR1, handle_signal);

      try
      {
        context->Setup(opts);
      }
      catch (llarp::util::bind_socket_error& ex)
      {
        llarp::log::error(logcat, "{}, is llarpd already running? 🤔", ex.what());
        exit_code.set_value(1);
        return;
      }
      catch (std::exception& ex)
      {
        llarp::log::error(logcat, "failed to start up llarpd: {}", ex.what());
        exit_code.set_value(1);
        return;
      }
      active_loop.store(context->loop, std::memory_order_release);
      ctx_open.store(true, std::memory_order_release);
      auto result = context->Run(opts);
      close_ctx_gate();
      exit_code.set_value(result);
    }
    catch (std::exception& e)
    {
      close_ctx_gate();
      llarp::log::error(logcat, "Fatal: caught exception while running: {}", e.what());
      exit_code.set_exception(std::current_exception());
    }
    catch (...)
    {
      close_ctx_gate();
      llarp::log::error(logcat, "Fatal: caught non-standard exception while running");
      exit_code.set_exception(std::current_exception());
    }
  }

}  // namespace

int
main(int argc, char* argv[])
{
  try
  {
    llarp::log::set_log_level(llarp::log::Level::lvl_info);
    return llarp_main(argc, argv);
  }
  catch (const std::exception& e)
  {
    llarp::log::error(logcat, "Fatal: unhandled exception in main: {}", e.what());
    return 1;
  }
  catch (...)
  {
    llarp::log::error(logcat, "Fatal: unhandled non-standard exception in main");
    return 1;
  }
}
