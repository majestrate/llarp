#pragma once
#ifndef ANDROID
#include <memory_resource>
#endif
#include <type_traits>
#include <llarp/util/common.hpp>
#include <llarp/util/mem.h>
#include <llarp/util/types.hpp>

#include <cassert>
#include <iterator>

#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <utility>
#include <algorithm>
#include <ranges>
#include <string_view>
#include <memory>
#include <span>
#include <vector>

namespace llarp
{
  // libc++ has no std::char_traits<uint8_t>, so this is a span rather than a string_view.
  using byte_view_t = std::span<const byte_t>;

  /// Bytes already consumed from `original`, which must be a prefix of the region `remaining`
  /// still points into (typically `remaining` is `original` after one or more `subspan` advances).
  inline std::span<byte_t>
  span_consumed(std::span<byte_t> original, std::span<byte_t> remaining)
  {
    assert(remaining.data() >= original.data());
    return original.first(static_cast<size_t>(remaining.data() - original.data()));
  }

  inline std::span<const byte_t>
  span_consumed(std::span<const byte_t> original, std::span<const byte_t> remaining)
  {
    assert(remaining.data() >= original.data());
    return original.first(static_cast<size_t>(remaining.data() - original.data()));
  }

  inline byte_view_t
  to_byte_view(std::span<const byte_t> s)
  {
    return {s.data(), s.size()};
  }

  inline std::vector<byte_t>
  span_copy(std::span<const byte_t> s)
  {
    return {s.begin(), s.end()};
  }

  /// Bytes of a contiguous container, without copying them.
  /// Mutable elements are const_cast to const: the caller promises not to modify
  /// that memory while it is read through the returned span.
  template <typename Container>
  std::span<const byte_t>
  span_const_cast(Container& container)
  {
    auto* data = std::data(container);
    using Element = std::remove_reference_t<decltype(*data)>;
    static_assert(sizeof(std::remove_cv_t<Element>) == 1);
    if constexpr (std::is_const_v<Element>)
      return {reinterpret_cast<const byte_t*>(data), std::size(container)};
    else
    {
      auto* bytes = reinterpret_cast<byte_t*>(data);
      return {const_cast<const byte_t*>(bytes), std::size(container)};
    }
  }

  inline bool
  span_starts_with(std::span<const byte_t> data, std::string_view prefix)
  {
    if (data.size() < prefix.size())
      return false;
    return std::ranges::equal(
        prefix, std::string_view{reinterpret_cast<const char*>(data.data()), prefix.size()});
  }

  template <typename OutputIt>
  bool
  span_read_into(std::span<byte_t>& buf, OutputIt begin, OutputIt end)
  {
    auto dist = std::distance(begin, end);
    if (dist < 0 || static_cast<size_t>(dist) > buf.size())
      return false;
    std::ranges::copy(buf.first(static_cast<size_t>(dist)), begin);
    buf = buf.subspan(static_cast<size_t>(dist));
    return true;
  }

  template <typename InputIt>
  bool
  span_write(std::span<byte_t>& buf, InputIt begin, InputIt end)
  {
    auto dist = std::distance(begin, end);
    if (dist < 0 || static_cast<size_t>(dist) > buf.size())
      return false;
    std::ranges::copy(std::ranges::subrange(begin, end), buf.data());
    buf = buf.subspan(static_cast<size_t>(dist));
    return true;
  }

  bool
  span_writef(std::span<byte_t>& buf, const char* fmt, ...) __attribute__((format(printf, 2, 3)));

  bool
  span_put_uint16(std::span<byte_t>& buf, uint16_t i);
  bool
  span_put_uint32(std::span<byte_t>& buf, uint32_t i);
  bool
  span_put_uint64(std::span<byte_t>& buf, uint64_t i);

  bool
  span_read_uint16(std::span<byte_t>& buf, uint16_t& i);
  bool
  span_read_uint32(std::span<byte_t>& buf, uint32_t& i);
  bool
  span_read_uint64(std::span<byte_t>& buf, uint64_t& i);

  size_t
  span_read_until(std::span<const byte_t>& buf, char delim, byte_t* result, size_t resultlen);

  // Owns its bytes. Implicitly convertible to a mutable span of the whole allocation.
  struct OwnedBuffer
  {
    using bufptr_t = std::unique_ptr<byte_t[]>;

    bufptr_t buf;
    size_t sz;

    explicit OwnedBuffer(size_t sz) : buf{new byte_t[std::max(sz, size_t{1})]}, sz{sz}
    {}

    explicit OwnedBuffer(const byte_t* ptr, size_t sz) : OwnedBuffer{sz}
    {
      std::ranges::copy(std::span{ptr, sz}, buf.get());
    }

    explicit OwnedBuffer(std::span<const byte_t> s) : OwnedBuffer{s.data(), s.size()}
    {}

    OwnedBuffer(const OwnedBuffer&) = delete;
    OwnedBuffer&
    operator=(const OwnedBuffer&) = delete;
    OwnedBuffer(OwnedBuffer&&) = default;
    OwnedBuffer&
    operator=(OwnedBuffer&&) = delete;

    operator std::span<byte_t>()
    {
      return {buf.get(), sz};
    }

    operator std::span<const byte_t>() const
    {
      return {buf.get(), sz};
    }

    static OwnedBuffer
    copy_from(std::span<const byte_t> b);

    std::vector<byte_t>
    copy() const;
  };

}  // namespace llarp
