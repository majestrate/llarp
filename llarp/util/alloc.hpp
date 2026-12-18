#pragma once
#ifdef ENABLE_JEMALLOC
#include <jemalloc/jemalloc.h>
#include <new>

// Override global operator new
void*
operator new(std::size_t size);

void*
operator new(std::size_t size, const std::nothrow_t&) noexcept;

// Override global operator new[]
void*
operator new[](std::size_t size);

void*
operator new[](std::size_t size, const std::nothrow_t&) noexcept;

// Override C++17 over-aligned operator new / new[]
void*
operator new(std::size_t size, std::align_val_t al);

void*
operator new(std::size_t size, std::align_val_t al, const std::nothrow_t&) noexcept;

void*
operator new[](std::size_t size, std::align_val_t al);

void*
operator new[](std::size_t size, std::align_val_t al, const std::nothrow_t&) noexcept;

// Override global operator delete
void
operator delete(void* ptr) noexcept;

// Override global operator delete[]
void
operator delete[](void* ptr) noexcept;

// Override sized delete (C++14)
void
operator delete(void* ptr, std::size_t size) noexcept;

void
operator delete[](void* ptr, std::size_t size) noexcept;

// Override C++17 over-aligned delete / sized delete
void
operator delete(void* ptr, std::align_val_t al) noexcept;

void
operator delete[](void* ptr, std::align_val_t al) noexcept;

void
operator delete(void* ptr, std::size_t size, std::align_val_t al) noexcept;

void
operator delete[](void* ptr, std::size_t size, std::align_val_t al) noexcept;

#endif
