#pragma once

#include <llarp/util/ioctl.hpp>

#include <stdexcept>

namespace llarp::vpn
{
  class permission_error : public std::runtime_error
  {
   public:
    using std::runtime_error::runtime_error;
  };

  struct IOCTL : util::IOCTL
  {
    explicit IOCTL(int af);
    explicit IOCTL(const util::FD& fd);
  };
}  // namespace llarp::vpn
