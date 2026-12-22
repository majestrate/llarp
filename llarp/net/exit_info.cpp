#include <llarp/util/alloc.h>
#include <arpa/inet.h>

#include <llarp/net/exit_info.hpp>
#include <llarp/net/net.hpp>

namespace llarp
{
  std::string
  ExitInfo::ToString() const
  {
    char tmp[128] = {0};
    inet_ntop(AF_INET6, &ipAddress.s6_addr[0], tmp, sizeof(tmp));
    return fmt::format("[Exit {}]", tmp);
  }

}  // namespace llarp
