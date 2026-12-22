#pragma once
#include <llarp/util/aligned.hpp>
#include <llarp/util/buffer.hpp>
#include <llarp/util/mem.h>

#include <cctype>
#include <cstdio>

namespace llarp
{
  void
  Zero(void* ptr, size_t sz);

  template <typename T>
    requires is_aligned_buffer<T>
  void
  Zero(T& t)
  {
    Zero(t.data(), t.size());
  }

  template <typename T>
    requires is_aligned_buffer<T>
  bool
  IsZero(const T& t)
  {
    return ::sodium_is_zero(t.data(), t.size());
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
