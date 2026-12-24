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

  bool
  Introduction::IsExpired(llarp_time_t now) const
  {
    return now >= expiresAt;
  }

  bool
  Introduction::ExpiresSoon(llarp_time_t now, llarp_time_t dlt) const
  {
    return IsExpired(now + dlt);
  }

  bool
  Introduction::operator<(const Introduction& other) const
  {
    return std::tie(expiresAt, pathID, router, version, latency)
        < std::tie(other.expiresAt, other.pathID, other.router, other.version, other.latency);
  }

  bool
  Introduction::operator==(const Introduction& other) const
  {
    return pathID == other.pathID && router == other.router;
  }

  bool
  Introduction::operator!=(const Introduction& other) const
  {
    return pathID != other.pathID || router != other.router;
  }

  bool
  CompareIntroTimestamp::operator()(const Introduction& left, const Introduction& right) const
  {
    return left.expiresAt > right.expiresAt;
  }

}  // namespace llarp::service
