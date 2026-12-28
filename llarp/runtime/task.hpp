#pragma once

#include <atomic>
#include <concepts>
#include <coroutine>
#include <exception>
#include <memory>
#include <optional>
#include <stdexcept>
#include <type_traits>
#include <utility>
#include <variant>

namespace llarp::runtime
{
  template <typename T = void>
  class Task;
}  // namespace llarp::runtime

namespace llarp::runtime::detail
{
  void
  log_unhandled_task_exception(std::exception_ptr ex) noexcept;

  template <typename T>
  struct TaskPromiseBase
  {
    std::coroutine_handle<> continuation{};
    std::exception_ptr exception{};

    std::suspend_always
    initial_suspend() noexcept
    {
      return {};
    }

    struct FinalAwaiter
    {
      bool
      await_ready() noexcept
      {
        return false;
      }

      template <typename Promise>
      std::coroutine_handle<>
      await_suspend(std::coroutine_handle<Promise> h) noexcept
      {
        if (auto cont = h.promise().continuation)
          return cont;
        return std::noop_coroutine();
      }

      void
      await_resume() noexcept
      {}
    };

    FinalAwaiter
    final_suspend() noexcept
    {
      return {};
    }

    void
    unhandled_exception()
    {
      exception = std::current_exception();
    }

    void
    rethrow_if_needed()
    {
      if (exception)
        std::rethrow_exception(exception);
    }
  };

  template <>
  struct TaskPromiseBase<void>
  {
    std::coroutine_handle<> continuation{};
    std::exception_ptr exception{};
    std::shared_ptr<std::atomic<size_t>> owner_active{};

    std::suspend_always
    initial_suspend() noexcept
    {
      return {};
    }

    struct FinalAwaiter
    {
      bool
      await_ready() noexcept
      {
        return false;
      }

      template <typename Promise>
      std::coroutine_handle<>
      await_suspend(std::coroutine_handle<Promise> h) noexcept
      {
        if (auto cont = h.promise().continuation)
          return cont;
        if (auto active = std::move(h.promise().owner_active))
        {
          if (auto ex = std::move(h.promise().exception))
            log_unhandled_task_exception(std::move(ex));
          h.destroy();
          active->fetch_sub(1, std::memory_order_release);
        }
        return std::noop_coroutine();
      }

      void
      await_resume() noexcept
      {}
    };

    FinalAwaiter
    final_suspend() noexcept
    {
      return {};
    }

    void
    unhandled_exception()
    {
      exception = std::current_exception();
    }

    void
    rethrow_if_needed()
    {
      if (exception)
        std::rethrow_exception(exception);
    }
  };
}  // namespace llarp::runtime::detail

namespace llarp::runtime
{
  template <typename T>
  class [[nodiscard]] Task
  {
   public:
    struct promise_type : detail::TaskPromiseBase<T>
    {
      std::optional<T> value;

      Task
      get_return_object()
      {
        return Task{std::coroutine_handle<promise_type>::from_promise(*this)};
      }

      void
      return_value(T v)
      {
        value.emplace(std::move(v));
      }
    };

    using handle_type = std::coroutine_handle<promise_type>;

    Task() = default;

    explicit Task(handle_type h) noexcept : m_State{std::in_place_index<0>, h}
    {}

    /// Construct an immediately-ready Task<T> in-place without allocating a coroutine frame.
    template <typename... Args>
      requires std::constructible_from<T, Args...>
    static Task
    ready(Args&&... args) noexcept(std::is_nothrow_constructible_v<T, Args...>)
    {
      return Task{std::in_place_index<1>, std::forward<Args>(args)...};
    }

    Task(Task&& other) noexcept(std::is_nothrow_move_constructible_v<T>)
        : m_State{std::move(other.m_State)}
    {
      if (auto* h = std::get_if<0>(&other.m_State))
        *h = {};
    }

    Task&
    operator=(Task&& other) noexcept(
        std::is_nothrow_move_constructible_v<T> and std::is_nothrow_move_assignable_v<T>)
    {
      if (this != &other)
      {
        destroy();
        m_State = std::move(other.m_State);
        if (auto* h = std::get_if<0>(&other.m_State))
          *h = {};
      }
      return *this;
    }

    Task(const Task&) = delete;
    Task&
    operator=(const Task&) = delete;

    ~Task()
    {
      destroy();
    }

    bool
    await_ready() const noexcept
    {
      if (m_State.index() == 1)
        return true;
      const auto* h = std::get_if<0>(&m_State);
      return not h or not *h or h->done();
    }

    std::coroutine_handle<>
    await_suspend(std::coroutine_handle<> cont) noexcept
    {
      auto* h = std::get_if<0>(&m_State);
      if (not h or not *h)
        return cont;
      h->promise().continuation = cont;
      return *h;
    }

    T
    await_resume()
    {
      if (auto* v = std::get_if<1>(&m_State))
        return std::move(*v);
      auto h = std::get<0>(m_State);
      if (not h)
        throw std::logic_error{"cannot await empty Task"};
      h.promise().rethrow_if_needed();
      auto& val = h.promise().value;
      if (not val.has_value())
        throw std::bad_optional_access{};
      return std::move(*val);
    }

    handle_type
    release() noexcept
    {
      if (auto* h = std::get_if<0>(&m_State))
        return std::exchange(*h, {});
      return {};
    }

    handle_type
    handle() const noexcept
    {
      if (const auto* h = std::get_if<0>(&m_State))
        return *h;
      return {};
    }

   private:
    template <typename... Args>
    explicit Task(std::in_place_index_t<1>, Args&&... args) noexcept(
        std::is_nothrow_constructible_v<T, Args...>)
        : m_State{std::in_place_index<1>, std::forward<Args>(args)...}
    {}

    void
    destroy()
    {
      if (auto* h = std::get_if<0>(&m_State); h and *h)
      {
        h->destroy();
        *h = {};
      }
    }

    std::variant<handle_type, T> m_State{std::in_place_index<0>, handle_type{}};
  };

  template <>
  class [[nodiscard]] Task<void>
  {
   public:
    struct promise_type : detail::TaskPromiseBase<void>
    {
      Task
      get_return_object()
      {
        return Task{std::coroutine_handle<promise_type>::from_promise(*this)};
      }

      void
      return_void() noexcept
      {}
    };

    using handle_type = std::coroutine_handle<promise_type>;

    Task() = default;

    explicit Task(handle_type h) noexcept : m_Handle{h}
    {}

    /// Construct an immediately-ready Task<void> without allocating a coroutine frame.
    static Task
    ready() noexcept
    {
      return Task{};
    }

    Task(Task&& other) noexcept : m_Handle{std::exchange(other.m_Handle, {})}
    {}

    Task&
    operator=(Task&& other) noexcept
    {
      if (this != &other)
      {
        destroy();
        m_Handle = std::exchange(other.m_Handle, {});
      }
      return *this;
    }

    Task(const Task&) = delete;
    Task&
    operator=(const Task&) = delete;

    ~Task()
    {
      destroy();
    }

    bool
    await_ready() const noexcept
    {
      return not m_Handle or m_Handle.done();
    }

    std::coroutine_handle<>
    await_suspend(std::coroutine_handle<> cont) noexcept
    {
      m_Handle.promise().continuation = cont;
      return m_Handle;
    }

    void
    await_resume()
    {
      if (m_Handle)
        m_Handle.promise().rethrow_if_needed();
    }

    handle_type
    release() noexcept
    {
      return std::exchange(m_Handle, {});
    }

    handle_type
    handle() const noexcept
    {
      return m_Handle;
    }

   private:
    void
    destroy()
    {
      if (m_Handle)
      {
        m_Handle.destroy();
        m_Handle = {};
      }
    }

    handle_type m_Handle{};
  };

  /// Create an immediately-ready Task<T> without allocating a coroutine frame.
  template <typename T>
  Task<std::decay_t<T>>
  make_ready_task(T&& value) noexcept(std::is_nothrow_constructible_v<std::decay_t<T>, T&&>)
  {
    return Task<std::decay_t<T>>::ready(std::forward<T>(value));
  }

  /// Create an immediately-ready Task<void> without allocating a coroutine frame.
  inline Task<void>
  make_ready_task() noexcept
  {
    return Task<void>::ready();
  }

  template <typename T>
  struct is_task : std::false_type
  {};

  template <typename T>
  struct is_task<Task<T>> : std::true_type
  {};

  template <typename T>
  inline constexpr bool is_task_v = is_task<std::remove_cvref_t<T>>::value;

  /// Asynchronous coroutine generator supporting both `co_await` and `co_yield`.
  template <typename T>
  class [[nodiscard]] AsyncGenerator
  {
   public:
    struct promise_type
    {
      std::optional<T> value;
      std::coroutine_handle<> continuation{};
      std::exception_ptr exception{};

      AsyncGenerator
      get_return_object() noexcept
      {
        return AsyncGenerator{std::coroutine_handle<promise_type>::from_promise(*this)};
      }

      std::suspend_always
      initial_suspend() noexcept
      {
        return {};
      }

      struct YieldAwaiter
      {
        bool
        await_ready() const noexcept
        {
          return false;
        }

        std::coroutine_handle<>
        await_suspend(std::coroutine_handle<promise_type> h) noexcept
        {
          if (auto cont = std::exchange(h.promise().continuation, {}))
            return cont;
          return std::noop_coroutine();
        }

        void
        await_resume() const noexcept
        {}
      };

      YieldAwaiter
      yield_value(T v) noexcept(std::is_nothrow_move_constructible_v<T>)
      {
        value.emplace(std::move(v));
        return {};
      }

      YieldAwaiter
      final_suspend() noexcept
      {
        value.reset();
        return {};
      }

      void
      return_void() noexcept
      {}

      void
      unhandled_exception()
      {
        exception = std::current_exception();
      }
    };

    using handle_type = std::coroutine_handle<promise_type>;

    AsyncGenerator() = default;

    explicit AsyncGenerator(handle_type h) noexcept : m_Handle{h}
    {}

    AsyncGenerator(AsyncGenerator&& other) noexcept : m_Handle{std::exchange(other.m_Handle, {})}
    {}

    AsyncGenerator&
    operator=(AsyncGenerator&& other) noexcept
    {
      if (this != &other)
      {
        destroy();
        m_Handle = std::exchange(other.m_Handle, {});
      }
      return *this;
    }

    AsyncGenerator(const AsyncGenerator&) = delete;
    AsyncGenerator&
    operator=(const AsyncGenerator&) = delete;

    ~AsyncGenerator()
    {
      destroy();
    }

    explicit
    operator bool() const noexcept
    {
      return static_cast<bool>(m_Handle);
    }

    struct NextAwaiter
    {
      handle_type handle;

      bool
      await_ready() const noexcept
      {
        return not handle or handle.done();
      }

      std::coroutine_handle<>
      await_suspend(std::coroutine_handle<> cont) noexcept
      {
        handle.promise().continuation = cont;
        return handle;
      }

      std::optional<T>
      await_resume()
      {
        if (not handle)
          return std::nullopt;
        if (auto ex = std::exchange(handle.promise().exception, nullptr))
          std::rethrow_exception(ex);
        if (handle.done())
          return std::nullopt;
        auto out = std::move(handle.promise().value);
        handle.promise().value.reset();
        return out;
      }
    };

    NextAwaiter
    next() noexcept
    {
      return NextAwaiter{m_Handle};
    }

   private:
    void
    destroy()
    {
      if (m_Handle)
      {
        m_Handle.destroy();
        m_Handle = {};
      }
    }

    handle_type m_Handle{};
  };
}  // namespace llarp::runtime
