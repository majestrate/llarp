#pragma once

#include <llarp/router_contact.hpp>
#include <llarp/router_id.hpp>

#include <coroutine>
#include <memory>
#include <vector>

namespace llarp
{
  class NodeDB;

  namespace service
  {
    struct RouterLookupWaiter
    {
      std::coroutine_handle<> handle{};
      std::vector<RouterContact> results{};
    };

    struct RouterLookupJob
    {
      RouterLookupJob(
          uint64_t txid,
          llarp_time_t started,
          RouterID router,
          std::shared_ptr<NodeDB> nodedb,
          RouterLookupWaiter* waiter);

      RouterID router;
      std::shared_ptr<NodeDB> nodedb;
      RouterLookupWaiter* waiter;
      uint64_t txid;
      llarp_time_t started;

      bool
      IsExpired(llarp_time_t now) const
      {
        if (now < started)
          return false;
        return now - started > 30s;
      }

      void
      InformResult(std::vector<RouterContact> result);
    };
  }  // namespace service
}  // namespace llarp
