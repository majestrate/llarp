#pragma once

// Specializations for assigning from a char into an output iterator, used by hex/base32z/base64
// decoding to bytes.

#include <concepts>
#include <iterator>
#include <span>
#include <string_view>
#include <type_traits>

#include <llarp/util/types.hpp>

namespace llarp::detail
{

  template <typename T>
  concept byte_like = sizeof(T) == 1;

  template <typename T>
  inline constexpr bool is_byte_span_v = false;
  template <byte_like Char, std::size_t Extent>
  inline constexpr bool is_byte_span_v<std::span<Char, Extent>> = true;

  template <typename T>
  concept is_byte_span = is_byte_span_v<std::remove_cvref_t<T>>;

  template <typename T>
  inline constexpr bool is_const_byte_span_v = false;
  template <byte_like Char>
  inline constexpr bool is_const_byte_span_v<std::span<const Char>> = true;

  template <typename T>
  concept is_const_byte_span = is_const_byte_span_v<std::remove_cvref_t<T>>;

  template <typename OutputIt>
  concept has_container_type = requires { typename OutputIt::container_type::value_type; };

  template <typename OutputIt>
  concept has_reference_iterator = !has_container_type<OutputIt> && requires {
    typename std::iterator_traits<OutputIt>::reference;
    requires std::is_reference_v<typename std::iterator_traits<OutputIt>::reference>;
  };

  // Fallback - we just try a char
  template <typename OutputIt>
  struct byte_type
  {
    using type = char;
  };

  // Support for things like std::back_inserter:
  template <has_container_type OutputIt>
  struct byte_type<OutputIt>
  {
    using type = typename OutputIt::container_type::value_type;
  };

  // iterator, raw pointers:
  template <has_reference_iterator OutputIt>
  struct byte_type<OutputIt>
  {
    using type = std::remove_reference_t<typename std::iterator_traits<OutputIt>::reference>;
  };

  template <typename OutputIt>
  using byte_type_t = typename byte_type<OutputIt>::type;

}  // namespace llarp::detail

namespace llarp
{

  template <typename T>
  concept const_span_compatible = std::convertible_to<const T&, std::string_view>
      || detail::is_byte_span<T> || std::constructible_from<std::span<const char>, const T&>
      || std::constructible_from<std::span<const unsigned char>, const T&>
      || std::constructible_from<std::span<const std::byte>, const T&>
      || std::constructible_from<std::span<const signed char>, const T&>;

  template <detail::byte_like OutChar = byte_t, const_span_compatible T>
  inline std::span<const OutChar>
  to_const_span(const T& x)
  {
    if constexpr (std::convertible_to<const T&, std::string_view>)
    {
      std::string_view sv{x};
      return {reinterpret_cast<const OutChar*>(sv.data()), sv.size()};
    }
    else if constexpr (detail::is_byte_span<T>)
      return {reinterpret_cast<const OutChar*>(x.data()), x.size()};
    else if constexpr (std::constructible_from<std::span<const char>, const T&>)
    {
      std::span<const char> s{x};
      return {reinterpret_cast<const OutChar*>(s.data()), s.size()};
    }
    else if constexpr (std::constructible_from<std::span<const unsigned char>, const T&>)
    {
      std::span<const unsigned char> s{x};
      return {reinterpret_cast<const OutChar*>(s.data()), s.size()};
    }
    else if constexpr (std::constructible_from<std::span<const std::byte>, const T&>)
    {
      std::span<const std::byte> s{x};
      return {reinterpret_cast<const OutChar*>(s.data()), s.size()};
    }
    else
    {
      std::span<const signed char> s{x};
      return {reinterpret_cast<const OutChar*>(s.data()), s.size()};
    }
  }

}  // namespace llarp
