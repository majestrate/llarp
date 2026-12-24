#include <llarp/util/alloc.h>
#include <llarp/vpn/common.hpp>

#include <netinet/in.h>
#include <sys/socket.h>

namespace llarp::vpn
{
  IOCTL::IOCTL(int af) : util::IOCTL{::socket(af, SOCK_DGRAM, IPPROTO_IP)}
  {}

  IOCTL::IOCTL(const util::FD& fd) : util::IOCTL{fd}
  {}
}  // namespace llarp::vpn
