#pragma once

// Header for making actual log statements such as llarp::log::info and so on work.

#include <string>
#include <string_view>
#include <fmt/format.h>
#include <llarp/util/source_location.hpp>
#include <llarp/util/str.hpp>
#include <llarp/util/time.hpp>
#include <memory>

namespace llarp::log
{

  enum class Level : int
  {
    lvl_trace = 0,
    lvl_debug = 1,
    lvl_info = 2,
    lvl_warning = 3,
    lvl_error = 4,
    off = 99
  };

  Level
  level_from_string(std::string_view str);

  std::string
  to_string(Level lvl);

  class CategoryLogger
  {
    Level m_MinLevel;
    std::string m_Name;

   public:
    CategoryLogger(std::string_view name);

    void
    min_level(Level lvl);

    bool
    should_log(Level lvl) const;

    void
    on_log_event(Level lvl, const llarp::util::source_location& loc, const std::string& msg) const;
  };

  using CategoryLogger_ptr = std::shared_ptr<CategoryLogger>;
}  // namespace llarp::log

namespace llarp::log::detail
{
  template <typename... TArgs>
  std::string
  make_message(fmt::format_string<TArgs...> format, TArgs&&... args)
  {
    return fmt::format(format, std::forward<TArgs>(args)...);
  }

}  // namespace llarp::log::detail

namespace llarp::log
{
  template <typename... T>
  struct trace
  {
    trace(
        const CategoryLogger_ptr& cat_logger,
        fmt::format_string<T...> format,
        T&&... args,
        const llarp::util::source_location& location = llarp::util::source_location::current())
    {
      if (not cat_logger)
        return;
      if (cat_logger->should_log(Level::lvl_trace))
        cat_logger->on_log_event(
            Level::lvl_trace, location, detail::make_message(format, std::forward<T>(args)...));
    }
  };

  template <typename... T>
  struct debug
  {
    debug(
        const CategoryLogger_ptr& cat_logger,
        fmt::format_string<T...> format,
        T&&... args,
        const llarp::util::source_location& location = llarp::util::source_location::current())
    {
      if (not cat_logger)
        return;
      if (cat_logger->should_log(Level::lvl_debug))
        cat_logger->on_log_event(
            Level::lvl_debug, location, detail::make_message(format, std::forward<T>(args)...));
    }
  };

  template <typename... T>
  struct info
  {
    info(
        const CategoryLogger_ptr& cat_logger,
        fmt::format_string<T...> format,
        T&&... args,
        const llarp::util::source_location& location = llarp::util::source_location::current())
    {
      if (not cat_logger)
        return;
      if (cat_logger->should_log(Level::lvl_info))
        cat_logger->on_log_event(
            Level::lvl_info, location, detail::make_message(format, std::forward<T>(args)...));
    }
  };

  template <typename... T>
  struct warning
  {
    warning(
        const CategoryLogger_ptr& cat_logger,
        fmt::format_string<T...> format,
        T&&... args,
        const llarp::util::source_location& location = llarp::util::source_location::current())
    {
      if (not cat_logger)
        return;
      if (cat_logger->should_log(Level::lvl_warning))
        cat_logger->on_log_event(
            Level::lvl_warning, location, detail::make_message(format, std::forward<T>(args)...));
    }
  };

  template <typename... T>
  struct error
  {
    error(
        const CategoryLogger_ptr& cat_logger,
        fmt::format_string<T...> format,
        T&&... args,
        const llarp::util::source_location& location = llarp::util::source_location::current())
    {
      if (not cat_logger)
        return;
      if (cat_logger->should_log(Level::lvl_error))
        cat_logger->on_log_event(
            Level::lvl_error, location, detail::make_message(format, std::forward<T>(args)...));
    }
  };

  template <typename... T>
  trace(const CategoryLogger_ptr& cat, fmt::format_string<T...> fmt, T&&... args) -> trace<T...>;

  template <typename... T>
  debug(const CategoryLogger_ptr& cat, fmt::format_string<T...> fmt, T&&... args) -> debug<T...>;

  template <typename... T>
  info(const CategoryLogger_ptr& cat, fmt::format_string<T...> fmt, T&&... args) -> info<T...>;

  template <typename... T>
  warning(const CategoryLogger_ptr& cat, fmt::format_string<T...> fmt, T&&... args)
      -> warning<T...>;

  template <typename... T>
  error(const CategoryLogger_ptr& cat, fmt::format_string<T...> fmt, T&&... args) -> error<T...>;

  CategoryLogger_ptr
  Cat(std::string_view name) noexcept;

  void
  set_log_level(Level lvl);

  inline void
  set_log_level(std::string lvl)
  {
    set_log_level(level_from_string(lowercase_ascii_string(std::move(lvl))));
  }
}  // namespace llarp::log
