#pragma once
#include <llarp/util/aligned.hpp>
#include <llarp/util/buffer.hpp>

#include <sodium/utils.h>

#include <array>
#include <cctype>
#include <concepts>
#include <cstdio>
#include <ranges>
#include <span>
#include <type_traits>

namespace llarp
{
  namespace
  {
    template <typename T>
    concept has_data_and_size = requires(T& value, const T& cvalue) {
      { value.data() } -> std::convertible_to<uint8_t*>;
      { cvalue.data() } -> std::convertible_to<const uint8_t*>;
      { value.size() } -> std::convertible_to<size_t>;
      { cvalue.size() } -> std::convertible_to<size_t>;
    };
  }  // namespace

  template <typename T>
    requires has_data_and_size<T>
  void
  Zero(T& t)
  {
    ::sodium_memzero(t.data(), t.size());
  }

  template <typename T>
    requires has_data_and_size<T>
  void
  Zero(T&& t)
  {
    ::sodium_memzero(t.data(), t.size());
  }

  template <typename T>
    requires has_data_and_size<T>
  bool
  IsZero(const T& t)
  {
    return ::sodium_is_zero(t.data(), t.size());
  }

  namespace detail
  {
    template <typename T>
    struct fixed_range_size;

    template <typename T, size_t N>
    struct fixed_range_size<std::array<T, N>> : std::integral_constant<size_t, N>
    {};

    template <typename T, size_t N>
      requires(N != std::dynamic_extent)
    struct fixed_range_size<std::span<T, N>> : std::integral_constant<size_t, N>
    {};

    template <typename T>
      requires std::is_bounded_array_v<T>
    struct fixed_range_size<T> : std::integral_constant<size_t, std::extent_v<T>>
    {};

    template <typename T>
      requires(is_aligned_buffer<T> and not is_std_array<T>)
    struct fixed_range_size<T> : std::integral_constant<size_t, T::SIZE>
    {};

    template <typename T>
    concept has_fixed_range_size = requires {
      { fixed_range_size<std::remove_cvref_t<T>>::value } -> std::convertible_to<size_t>;
    };

    template <typename T>
    inline constexpr size_t fixed_range_size_v = fixed_range_size<std::remove_cvref_t<T>>::value;
  }  // namespace detail

  /// Constant-time equality check over two fixed-size contiguous ranges with identical
  /// uniquely-represented value types and equal non-zero compile-time sizes.
  template <typename A, typename B = A>
    requires std::ranges::contiguous_range<const A> and std::ranges::sized_range<const A>
      and std::ranges::contiguous_range<const B> and std::ranges::sized_range<const B>
      and detail::has_fixed_range_size<A> and detail::has_fixed_range_size<B>
      and std::same_as<std::ranges::range_value_t<const A>, std::ranges::range_value_t<const B>>
      and std::has_unique_object_representations_v<std::ranges::range_value_t<const A>>
  bool
  ConstTimeEq(const A& a, const B& b) noexcept
  {
    constexpr size_t size_a = detail::fixed_range_size_v<A>;
    constexpr size_t size_b = detail::fixed_range_size_v<B>;
    static_assert(size_a == size_b, "ConstTimeEq requires equal compile-time sizes");
    static_assert(size_a > 0, "ConstTimeEq requires non-zero compile-time size");
    return ::sodium_memcmp(
               std::ranges::data(a),
               std::ranges::data(b),
               size_a * sizeof(std::ranges::range_value_t<const A>))
        == 0;
  }

  template <typename T>
  void
  dumphex(const uint8_t* t)
  {
    size_t idx = 0;
    while (idx < sizeof(T))
    {
      printf("%.2x ", t[idx++]);
      if (idx % 8 == 0)
        printf("\n");
    }
  }

  template <size_t align = 128>
  void
  DumpBufferHex(std::span<const byte_t> buff)
  {
    size_t idx = 0;
    printf("buffer of size %zu\n", buff.size());
    while (idx < buff.size())
    {
      printf("%.2x", buff[idx]);
      ++idx;
      if (idx % align == 0)
        printf("\n");
    }
    printf("\n");
    fflush(stdout);
  }

  template <size_t align = 128>
  void
  DumpBuffer(std::span<const byte_t> buff)
  {
    size_t idx = 0;
    printf("buffer of size %zu\n", buff.size());
    while (idx < buff.size())
    {
      if (std::isprint(buff[idx]))
        printf("%c", buff[idx]);
      else
        printf(".");
      ++idx;
      if (idx % align == 0)
        printf("\n");
    }
    printf("\n");
    fflush(stdout);
  }

}  // namespace llarp
