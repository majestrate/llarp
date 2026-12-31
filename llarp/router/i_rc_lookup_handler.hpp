#pragma once

#include <llarp/router_contact.hpp>
#include <llarp/router_id.hpp>
#include <llarp/runtime/task.hpp>
#include <llarp/util/types.hpp>

#include <optional>

namespace llarp
{
  struct RouterContact;

  enum class RCRequestResult
  {
    Success,
    InvalidRouter,
    RouterNotFound,
    BadRC
  };

  struct RCRequestOutcome
  {
    std::optional<RouterContact> rc;
    RCRequestResult result = RCRequestResult::RouterNotFound;
  };

  struct I_RCLookupHandler
  {
    virtual ~I_RCLookupHandler() = default;

    virtual runtime::Task<RCRequestOutcome>
    GetRC(RouterID router, bool forceLookup = false) = 0;

    virtual bool
    PathIsAllowed(const RouterID& remote) const = 0;

    virtual bool
    SessionIsAllowed(const RouterID& remote) const = 0;

    virtual runtime::Task<bool>
    CheckRC(RouterContact rc) const = 0;

    virtual bool
    CheckRenegotiateValid(RouterContact newrc, RouterContact oldrc) = 0;

    virtual runtime::Task<void>
    PeriodicUpdate(llarp_time_t now) = 0;

    virtual runtime::Task<void>
    ExploreNetwork() = 0;

    virtual size_t
    NumberOfStrictConnectRouters() const = 0;
  };

}  // namespace llarp
