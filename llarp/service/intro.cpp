#include <llarp/util/alloc.h>
#include <llarp/service/intro.hpp>
#include <llarp/util/time.hpp>

namespace llarp::service
{

  void
  Introduction::Clear()
  {
    router.Zero();
    pathID.Zero();
    latency = 0s;
    expiresAt = 0s;
  }

  std::string
  Introduction::ToString() const
  {
    return fmt::format(
        "[Intro k={} l={} p={} v={} x={}]",
        RouterID{router},
        latency.count(),
        pathID,
        version,
        expiresAt.count());
  }

}  // namespace llarp::service
