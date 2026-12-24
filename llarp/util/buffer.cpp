#include <llarp/util/alloc.h>
#include <llarp/util/buffer.hpp>
#include <llarp/encoding/endian.hpp>

#include <cstdarg>
#include <cstdio>
#include <algorithm>

namespace llarp
{
  bool
  span_writef(std::span<byte_t>& buf, const char* fmt, ...)
  {
    va_list args;
    va_start(args, fmt);
    int written = vsnprintf(reinterpret_cast<char*>(buf.data()), buf.size(), fmt, args);
    va_end(args);
    if (written <= 0)
      return false;
    if (buf.size() < static_cast<size_t>(written))
      return false;
    buf = buf.subspan(static_cast<size_t>(written));
    return true;
  }

  namespace
  {
    template <typename UInt>
    bool
    put(std::span<byte_t>& buf, UInt i)
    {
      if (buf.size() < sizeof(UInt))
        return false;
      llarp::write_host_as_big(i, buf.data());
      buf = buf.subspan(sizeof(UInt));
      return true;
    }

    template <typename UInt>
    bool
    read(std::span<byte_t>& buf, UInt& i)
    {
      if (buf.size() < sizeof(UInt))
        return false;
      i = llarp::load_big_to_host<UInt>(buf.data());
      buf = buf.subspan(sizeof(UInt));
      return true;
    }

  }  // namespace

  bool
  span_put_uint16(std::span<byte_t>& buf, uint16_t i)
  {
    return put(buf, i);
  }

  bool
  span_put_uint64(std::span<byte_t>& buf, uint64_t i)
  {
    return put(buf, i);
  }

  bool
  span_put_uint32(std::span<byte_t>& buf, uint32_t i)
  {
    return put(buf, i);
  }

  bool
  span_read_uint16(std::span<byte_t>& buf, uint16_t& i)
  {
    return read(buf, i);
  }

  bool
  span_read_uint32(std::span<byte_t>& buf, uint32_t& i)
  {
    return read(buf, i);
  }

  bool
  span_read_uint64(std::span<byte_t>& buf, uint64_t& i)
  {
    return read(buf, i);
  }

  size_t
  span_read_until(std::span<const byte_t>& buf, char c_delim, byte_t* result, size_t resultsize)
  {
    const auto delim = static_cast<byte_t>(c_delim);
    size_t nread = 0;

    while (!buf.empty() && buf.front() != delim && resultsize)
    {
      *result = buf.front();
      buf = buf.subspan(1);
      result++;
      resultsize--;
      nread++;
    }

    if (!buf.empty())
      return nread;

    return 0;
  }

  std::vector<byte_t>
  OwnedBuffer::copy() const
  {
    std::vector<byte_t> ret;
    ret.resize(sz);
    const auto* ptr = buf.get();
    std::ranges::copy(std::span{ptr, sz}, ret.data());
    return ret;
  }

  OwnedBuffer
  OwnedBuffer::copy_from(std::span<const byte_t> b)
  {
    return OwnedBuffer{b};
  }

  std::span<byte_t>
  span_consumed(std::span<byte_t> original, std::span<byte_t> remaining)
  {
    assert(remaining.data() >= original.data());
    return original.first(static_cast<size_t>(remaining.data() - original.data()));
  }

  std::span<const byte_t>
  span_consumed(std::span<const byte_t> original, std::span<const byte_t> remaining)
  {
    assert(remaining.data() >= original.data());
    return original.first(static_cast<size_t>(remaining.data() - original.data()));
  }

  byte_view_t
  to_byte_view(std::span<const byte_t> s)
  {
    return {s.data(), s.size()};
  }

  std::vector<byte_t>
  span_copy(std::span<const byte_t> s)
  {
    return {s.begin(), s.end()};
  }

  bool
  span_starts_with(std::span<const byte_t> data, std::string_view prefix)
  {
    if (data.size() < prefix.size())
      return false;
    return std::ranges::equal(
        prefix, std::string_view{reinterpret_cast<const char*>(data.data()), prefix.size()});
  }

  OwnedBuffer::OwnedBuffer(size_t sz) : buf{new byte_t[std::max(sz, size_t{1})]}, sz{sz}
  {}

  OwnedBuffer::OwnedBuffer(const byte_t* ptr, size_t sz) : OwnedBuffer{sz}
  {
    std::ranges::copy(std::span{ptr, sz}, buf.get());
  }

  OwnedBuffer::OwnedBuffer(std::span<const byte_t> s) : OwnedBuffer{s.data(), s.size()}
  {}

  OwnedBuffer::
  operator std::span<byte_t>()
  {
    return {buf.get(), sz};
  }

  OwnedBuffer::
  operator std::span<const byte_t>() const
  {
    return {buf.get(), sz};
  }

}  // namespace llarp
