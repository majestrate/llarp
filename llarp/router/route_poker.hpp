#pragma once

#include <unordered_map>
#include <string>
#include <memory>
#include <optional>
#include <llarp/ev/ev.hpp>
#include <llarp/net/net_int.hpp>
#include <llarp/runtime/actor.hpp>
#include <llarp/runtime/task.hpp>

namespace llarp
{
  struct AbstractRouter;

  struct RoutePoker : public std::enable_shared_from_this<RoutePoker>
  {
    void
    AddRoute(net::ipv4addr_t ip);

    void
    DelRoute(net::ipv4addr_t ip);

    void
    Start(AbstractRouter* router);

    ~RoutePoker();

    /// explicitly put routes up
    runtime::Task<void>
    Up();

    /// explicitly put routes down
    runtime::Task<void>
    Down();

    /// set dns resolver
    /// pass in if we are using exit node mode right now  as a bool
    void
    SetDNSMode(bool using_exit_mode) const;

    void
    DeleteAllRoutes();

    size_t
    PokedRouteCount() const noexcept
    {
      return m_PokedRoutes.size();
    }

   private:
    static runtime::Task<void>
    RunLoop(EventLoop_ptr loop, runtime::Actor& logic, std::weak_ptr<RoutePoker> self);

    runtime::Task<void>
    Update();

    bool
    IsEnabled() const;

    void
    DisableAllRoutes();

    void
    RefreshAllRoutes();

    void
    EnableRoute(net::ipv4addr_t ip, net::ipv4addr_t gateway);

    void
    DisableRoute(net::ipv4addr_t ip, net::ipv4addr_t gateway);

    std::unordered_map<net::ipv4addr_t, net::ipv4addr_t> m_PokedRoutes;

    std::optional<net::ipv4addr_t> m_CurrentGateway;

    AbstractRouter* m_Router = nullptr;
    bool m_up{false};
  };
}  // namespace llarp
