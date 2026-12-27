#pragma once

#include <llarp/constants/link_layer.hpp>
#include <llarp/util/aligned.hpp>
#include <llarp/util/buffer.hpp>
#include <llarp/util/mem.hpp>

#include <algorithm>
#include <span>
#include <vector>
#include <stdexcept>

namespace llarp
{
  /// encrypted buffer base type
  template <size_t bufsz = MAX_LINK_MSG_SIZE>
  struct Encrypted
  {
    Encrypted(Encrypted&& other)
    {
      _sz = std::move(other._sz);
      _buf = std::move(other._buf);
    }

    Encrypted(const Encrypted& other) : Encrypted(other.data(), other.size())
    {}

    Encrypted()
    {
      Clear();
    }

    void
    Clear()
    {
      Zero(_buf);
      _sz = 0;
    }

    Encrypted(const byte_t* buf, size_t sz)
    {
      if (sz <= bufsz)
      {
        _sz = sz;
        if (buf)
          memcpy(_buf.data(), buf, sz);
        else
          llarp::Zero(_buf);
      }
      else
        _sz = 0;
    }

    Encrypted(size_t sz) : Encrypted(nullptr, sz)
    {}

    bool
    operator==(const Encrypted& other) const
    {
      return _sz == other._sz && memcmp(data(), other.data(), _sz) == 0;
    }

    bool
    operator!=(const Encrypted& other) const
    {
      return !(*this == other);
    }

    Encrypted&
    operator=(const Encrypted& other)
    {
      if (this == &other)
        return *this;
      return Encrypted::operator=(std::span<const byte_t>{other});
    }

    Encrypted&
    operator=(std::span<const byte_t> buf)
    {
      if (buf.size() <= _buf.size())
      {
        _sz = buf.size();
        if (_sz)
          std::memmove(_buf.data(), buf.data(), _sz);
      }
      return *this;
    }

    void
    Fill(byte_t fill)
    {
      std::ranges::fill(std::span{_buf.data(), _sz}, fill);
    }

    void
    Randomize()
    {
      if (_sz)
        randombytes(_buf.data(), _sz);
    }

    std::span<byte_t>
    Buffer()
    {
      return {data(), size()};
    }

    size_t
    size()
    {
      return _sz;
    }

    size_t
    size() const
    {
      return _sz;
    }

    byte_t*
    data()
    {
      return _buf.data();
    }

    const byte_t*
    data() const
    {
      return _buf.data();
    }

    byte_t*
    begin()
    {
      return data();
    }

    byte_t*
    end()
    {
      return data() + size();
    }

    const byte_t*
    begin() const
    {
      return data();
    }

    const byte_t*
    end() const
    {
      return data() + size();
    }

   protected:
    AlignedBuffer<bufsz> _buf;
    size_t _sz;
  };  // namespace llarp
}  // namespace llarp
