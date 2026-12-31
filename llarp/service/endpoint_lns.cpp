#include <llarp/service/endpoint_lns.hpp>

namespace llarp::service
{
  void
  LNSResolver::Decay(llarp_time_t now)
  {
    nameCache.Decay(now);
  }

  void
  LNSResolver::CancelAll()
  {
    tracker.CancelAll();
  }

  std::optional<LNSLookupTracker::Addr_t>
  LNSResolver::GetCached(const std::string& name) const
  {
    return nameCache.Get(name);
  }

  std::optional<LNSLookupTracker::Addr_t>
  LNSResolver::HydrateCache(const std::string& name, std::optional<LNSLookupTracker::Addr_t> result)
  {
    if (result)
    {
      var::visit(
          [this, &result, &name](auto&& value) {
            if (value.IsZero())
            {
              nameCache.Remove(name);
              result = std::nullopt;
            }
          },
          *result);
    }
    if (result)
      nameCache.Put(name, *result);
    return result;
  }

  bool
  LNSResolver::HasExitMapping() const noexcept
  {
    for (const auto& [name, info] : startupMappings)
    {
      if (info.first.has_value())
        return true;
    }
    return false;
  }

}  // namespace llarp::service
