#pragma once
#include <llarp/util/types.hpp>
#include <llarp/util/buffer.hpp>
#include <fmt/ranges.h>
#include <llarp/util/formattable.hpp>

#include <llarp/encoding/hex.hpp>

#include <algorithm>
#include <array>
#include <cmath>
#include <compare>
#include <cstddef>
#include <cstring>
#include <span>
#include <tuple>
#include <type_traits>

extern "C"
{
  extern void
  randombytes(unsigned char* const ptr, unsigned long long sz);

  extern int
  sodium_is_zero(const unsigned char* n, const size_t nlen);
}

namespace llarp::service
{
  struct ConvoTag;
}

namespace llarp
{
  /// Assigns a value from a bare pointer to a fixzed size container.
  template <typename Container_t>
  struct AssignPtr
  {
    Container_t& ref;
    Container_t&
    operator=(const byte_t* ptr)
    {
      std::memcpy(ref.data(), ptr, ref.size());
      return ref;
    }
  };

  template <size_t sz>
  using AlignedBuffer = std::array<byte_t, sz>;

  // True if T implements aligned buffer style interface.
  template <typename T>
  constexpr inline bool is_aligned_buffer = false;

  template <typename T>
  constexpr inline bool is_std_array = false;

  template <size_t sz>
  constexpr inline bool is_std_array<std::array<uint8_t, sz>> = true;

  template <typename T, typename = void>
  struct aligned_buffer_size;

  template <typename T>
    requires(is_aligned_buffer<T> and not is_std_array<T>)
  struct aligned_buffer_size<T>
  {
    static constexpr size_t value = T::SIZE;
  };

  template <typename T>
    requires is_std_array<T>
  struct aligned_buffer_size<T>
  {
    static constexpr size_t value = std::tuple_size_v<T>;
  };

  template <typename T>
  inline constexpr size_t aligned_buffer_size_v = aligned_buffer_size<T>::value;

  template <typename T>
  inline constexpr bool allow_raw_randomize = true;

  template <typename T>
    requires(is_aligned_buffer<T> or is_std_array<T>) && allow_raw_randomize<T>
  void
  Randomize(T& t)
  {
    ::randombytes(t.data(), t.size());
    if constexpr (std::is_same_v<T, service::ConvoTag>)
      t.data()[0] = 0xfc;
  }

  void
  Randomize(std::span<byte_t> buf);

  template <typename T>
    requires is_aligned_buffer<T> or is_std_array<T>
  size_t
  overhead_for(const T& t) noexcept
  {
    if (::sodium_is_zero(t.data(), t.size()))
      return 0;
    // bencode overhead.
    return std::floor(std::log10(t.size())) + 1 + 1 + t.size();
  }

  template <typename Int_t>
    requires std::is_integral_v<Int_t> and std::is_unsigned_v<Int_t>
  size_t
  overhead_for(const Int_t& i) noexcept
  {
    // bencode overhead
    if (i == 0)
      return 1 + 2;
    return std::floor(std::log10(i)) + 1 + 2;
  }
}  // namespace llarp

namespace llarp::routing
{
  struct MessageHeader;
}

namespace llarp
{
  template <typename Msg_t>
    requires std::is_base_of_v<routing::MessageHeader, Msg_t>
  size_t
  overhead_for(const Msg_t& msg) noexcept
  {
    return msg.overhead();
  }

}  // namespace llarp

namespace fmt
{
  /// disable range formatting for aligned buffer.
  template <typename T>
  struct range_format_kind<T, char, std::enable_if_t<llarp::is_aligned_buffer<T>>>
  {
    static constexpr auto value = range_format::disabled;
  };

  // Any aligned buffer like gets hex formatted when output:
  template <typename T>
  struct formatter<
      T,
      char,
      std::enable_if_t<llarp::is_aligned_buffer<T> and not llarp::IsToStringFormattable<T>>>
      : formatter<std::string_view>
  {
    template <typename FormatContext>
    auto
    format(const T& val, FormatContext& ctx) const
    {
      auto it = llarp::hex_encoder{val.begin(), val.end()};
      return std::copy(it, it.end(), ctx.out());
    }
  };
}  // namespace fmt

namespace std
{
  template <size_t sz>
  struct hash<array<uint8_t, sz>>
  {
    static_assert(sz >= sizeof(size_t));

    std::size_t
    operator()(const array<uint8_t, sz>& buf) const noexcept
    {
      std::size_t h{};
      std::memcpy(&h, buf.data(), sizeof(std::size_t));
      return h;
    }
  };
}  // namespace std
