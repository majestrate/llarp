#pragma once

#include <atomic>
#include <coroutine>
#include <exception>
#include <memory>
#include <optional>
#include <type_traits>
#include <utility>

namespace llarp::runtime
{
  template <typename T = void>
  class Task;

  namespace detail
  {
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
  }  // namespace detail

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

    explicit Task(handle_type h) : m_Handle{h}
    {}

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

    T
    await_resume()
    {
      m_Handle.promise().rethrow_if_needed();
      return std::move(m_Handle.promise().value.value());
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

    explicit Task(handle_type h) : m_Handle{h}
    {}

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
