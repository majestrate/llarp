#include <llarp/util/alloc.h>
#include <llarp/service/lns_tracker.hpp>

namespace llarp::service
{
  bool
  LNSLookupTracker::RegisterWaiter(std::string name, std::size_t numPeers, NameLookupWaiter* waiter)
  {
    auto [itr, inserted] = m_PendingLookups.try_emplace(std::move(name), numPeers, waiter);
    if (not inserted)
    {
      itr->second.m_Waiters.push_back(waiter);
      return false;
    }
    return true;
  }

  void
  LNSLookupTracker::ReportResult(const std::string& name, std::optional<Addr_t> found)
  {
    auto it = m_PendingLookups.find(name);
    if (it == m_PendingLookups.end())
      return;
    if (found)
      it->second.m_CurrentValues.insert(*found);
    it->second.m_ResultsGotten++;
    if (it->second.IsDone())
    {
      auto info = std::move(it->second);
      m_PendingLookups.erase(it);
      const auto finalResult = info.FinalResult();
      for (auto* w : info.m_Waiters)
      {
        w->result = finalResult;
        w->handle.resume();
      }
    }
  }

  void
  LNSLookupTracker::CancelAll()
  {
    auto pending = std::exchange(m_PendingLookups, {});
    for (auto& [name, info] : pending)
    {
      for (auto* w : info.m_Waiters)
      {
        w->result = std::nullopt;
        if (auto h = std::exchange(w->handle, {}))
          h.resume();
      }
    }
  }

  bool
  LNSLookupTracker::LookupInfo::IsDone() const
  {
    return m_ResultsGotten == m_ResultsNeeded;
  }

  std::optional<LNSLookupTracker::Addr_t>
  LNSLookupTracker::LookupInfo::FinalResult() const
  {
    if (m_CurrentValues.size() == 1)
      return *m_CurrentValues.begin();
    return std::nullopt;
  }

  LNSLookupTracker::LookupInfo::LookupInfo(std::size_t wantResults, NameLookupWaiter* waiter)
      : m_Waiters{waiter}, m_ResultsNeeded{wantResults}
  {}

  LNSLookupTracker::~LNSLookupTracker()
  {
    CancelAll();
  }
}  // namespace llarp::service
