#ifdef ENABLE_JEMALLOC
#include <llarp/util/alloc.hpp>

// Override global operator new
void*
operator new(std::size_t size)
{
  void* ptr = ::malloc(size == 0 ? 1 : size);
  if (!ptr)
  {
    throw std::bad_alloc();
  }
  return ptr;
}

void*
operator new(std::size_t size, const std::nothrow_t&) noexcept
{
  return ::malloc(size == 0 ? 1 : size);
}

// Override global operator new[]
void*
operator new[](std::size_t size)
{
  void* ptr = ::malloc(size == 0 ? 1 : size);
  if (!ptr)
  {
    throw std::bad_alloc();
  }
  return ptr;
}

void*
operator new[](std::size_t size, const std::nothrow_t&) noexcept
{
  return ::malloc(size == 0 ? 1 : size);
}

// Override C++17 over-aligned operator new / new[]
void*
operator new(std::size_t size, std::align_val_t al)
{
  void* ptr = ::mallocx(size == 0 ? 1 : size, MALLOCX_ALIGN(static_cast<std::size_t>(al)));
  if (!ptr)
  {
    throw std::bad_alloc();
  }
  return ptr;
}

void*
operator new(std::size_t size, std::align_val_t al, const std::nothrow_t&) noexcept
{
  return ::mallocx(size == 0 ? 1 : size, MALLOCX_ALIGN(static_cast<std::size_t>(al)));
}

void*
operator new[](std::size_t size, std::align_val_t al)
{
  void* ptr = ::mallocx(size == 0 ? 1 : size, MALLOCX_ALIGN(static_cast<std::size_t>(al)));
  if (!ptr)
  {
    throw std::bad_alloc();
  }
  return ptr;
}

void*
operator new[](std::size_t size, std::align_val_t al, const std::nothrow_t&) noexcept
{
  return ::mallocx(size == 0 ? 1 : size, MALLOCX_ALIGN(static_cast<std::size_t>(al)));
}

// Override global operator delete
void
operator delete(void* ptr) noexcept
{
  ::free(ptr);
}

// Override global operator delete[]
void
operator delete[](void* ptr) noexcept
{
  ::free(ptr);
}

// Override sized delete (C++14)
void
operator delete(void* ptr, std::size_t size) noexcept
{
  if (ptr)
    ::sdallocx(ptr, size == 0 ? 1 : size, 0);
}

void
operator delete[](void* ptr, std::size_t size) noexcept
{
  if (ptr)
    ::sdallocx(ptr, size == 0 ? 1 : size, 0);
}

// Override C++17 over-aligned delete / sized delete
void
operator delete(void* ptr, std::align_val_t al) noexcept
{
  if (ptr)
    ::dallocx(ptr, MALLOCX_ALIGN(static_cast<std::size_t>(al)));
}

void
operator delete[](void* ptr, std::align_val_t al) noexcept
{
  if (ptr)
    ::dallocx(ptr, MALLOCX_ALIGN(static_cast<std::size_t>(al)));
}

void
operator delete(void* ptr, std::size_t size, std::align_val_t al) noexcept
{
  if (ptr)
    ::sdallocx(ptr, size == 0 ? 1 : size, MALLOCX_ALIGN(static_cast<std::size_t>(al)));
}

void
operator delete[](void* ptr, std::size_t size, std::align_val_t al) noexcept
{
  if (ptr)
    ::sdallocx(ptr, size == 0 ? 1 : size, MALLOCX_ALIGN(static_cast<std::size_t>(al)));
}

#endif
