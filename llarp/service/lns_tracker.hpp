#pragma once

#include <coroutine>
#include <optional>
#include <unordered_map>
#include <unordered_set>
#include <string>
#include <vector>

#include <llarp/service/address.hpp>
#include <llarp/router_id.hpp>
#include <llarp/encoding/variant.hpp>

namespace llarp::service
{
  struct NameLookupWaiter
  {
    std::coroutine_handle<> handle{};
    std::optional<std::variant<Address, RouterID>> result{};
  };

  /// tracks and manages consensus of lns names we fetch from the network
  class LNSLookupTracker
  {
   public:
    using Addr_t = std::variant<Address, RouterID>;

   private:
    struct LookupInfo
    {
      std::unordered_set<Addr_t> m_CurrentValues;
      std::vector<NameLookupWaiter*> m_Waiters;
      std::size_t m_ResultsGotten = 0;
      std::size_t m_ResultsNeeded = 0;

      LookupInfo(std::size_t wantResults, NameLookupWaiter* waiter)
          : m_Waiters{waiter}, m_ResultsNeeded{wantResults}
      {}

      bool
      IsDone() const;

      std::optional<Addr_t>
      FinalResult() const;
    };

    std::unordered_map<std::string, LookupInfo> m_PendingLookups;

   public:
    ~LNSLookupTracker()
    {
      CancelAll();
    }

    /// register a waiter for an lns name lookup.
    /// returns true if this caller should dispatch per-peer requests,
    /// or false if a lookup for `name` is already in flight.
    bool
    RegisterWaiter(std::string name, std::size_t numPeers, NameLookupWaiter* waiter);

    /// report one per-peer result for `name` and resume all waiters when consensus completes.
    void
    ReportResult(const std::string& name, std::optional<Addr_t> found);

    /// resolve and clear all pending waiters with std::nullopt.
    void
    CancelAll();
  };
}  // namespace llarp::service
