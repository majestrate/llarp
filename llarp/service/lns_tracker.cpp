#include <llarp/util/alloc.h>
#include <llarp/service/lns_tracker.hpp>

#include <utility>

namespace llarp::service
{
  runtime::Task<std::optional<LNSLookupTracker::Addr_t>>
  LNSLookupTracker::Lookup(std::string name, runtime::Task<std::optional<Addr_t>> lookup)
  {
    if (not m_PendingLookups.try_begin(name))
      co_return co_await m_PendingLookups.wait(name, [] {});

    std::optional<Addr_t> result;
    try
    {
      result = co_await std::move(lookup);
    }
    catch (...)
    {
      m_PendingLookups.resolve(name, std::nullopt);
      throw;
    }
    m_PendingLookups.resolve(name, result);
    co_return result;
  }

  void
  LNSLookupTracker::CancelAll()
  {
    m_PendingLookups.resolve_all(std::nullopt);
  }

  LNSLookupTracker::~LNSLookupTracker()
  {
    CancelAll();
  }
}  // namespace llarp::service
