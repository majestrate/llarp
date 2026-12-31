#include <llarp/service/endpoint_exit.hpp>

#include <llarp/util/logging.hpp>

namespace llarp::service
{
  static auto logcat = log::Cat("endpoint");

  void
  ExitMapper::MapRange(IPRange range, Address exit, std::string_view endpointName)
  {
    if (not exit.IsZero())
      log::info(logcat, "{} map {} to exit at {}", endpointName, range, exit);
    exitMap.Insert(range, exit);
  }

  bool
  ExitMapper::HasMappedExits() const noexcept
  {
    return not exitMap.Empty();
  }

  bool
  ExitMapper::ContainsExit(const Address& addr) const
  {
    return exitMap.ContainsValue(addr);
  }

  void
  ExitMapper::BlacklistSNode(RouterID snode)
  {
    snodeBlacklist.insert(snode);
  }

  const std::set<RouterID>&
  ExitMapper::SnodeBlacklist() const noexcept
  {
    return snodeBlacklist;
  }

}  // namespace llarp::service
