#include <llarp/util/alloc.h>
#include <llarp/service/convotag.hpp>
#include <algorithm>
#include <llarp/net/ip.hpp>

namespace llarp::service
{

  sockaddr_in6
  ConvoTag::ToV6() const
  {
    sockaddr_in6 saddr{};
    saddr.sin6_family = AF_INET6;
    std::ranges::copy(*this, saddr.sin6_addr.s6_addr);
    saddr.sin6_addr.s6_addr[0] = 0xfc;
    return saddr;
  }

  void
  ConvoTag::FromV6(sockaddr_in6 saddr)
  {
    std::ranges::copy(saddr.sin6_addr.s6_addr, data());
  }

}  // namespace llarp::service
