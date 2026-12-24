#pragma once

namespace llarp::util
{

  /// RAII wrapper for auto-closing a file descriptor.
  struct FD
  {
    explicit FD(int fd);

    FD(const FD&) = delete;
    FD(FD&&) = delete;

    ~FD();

    explicit
    operator int() const;

    int
    fd() const;

   private:
    int m_FD;
  };
}  // namespace llarp::util
