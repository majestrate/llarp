#include <llarp/util/alloc.h>
#include <llarp/router/route_poker.hpp>
#include <llarp/vpn/platform.hpp>
#include <llarp/router/abstractrouter.hpp>
#include <llarp/link/server.hpp>
#include <llarp/net/sock_addr.hpp>
#include <llarp/service/context.hpp>
#include <llarp/config/config.hpp>
#include <llarp/dns/platform.hpp>
#include <llarp/dns/server.hpp>
#include <unordered_set>

namespace llarp
{
  static auto logcat = log::Cat("route-poker");

  void
  RoutePoker::AddRoute(net::ipv4addr_t ip)
  {
    if (not m_up)
      return;
    bool has_existing = m_PokedRoutes.count(ip);
    // set up route and apply as needed
    auto& gw = m_PokedRoutes[ip];
    if (m_CurrentGateway)
    {
      const auto next_gw = *m_CurrentGateway;
      // remove existing mapping as needed
      if (has_existing)
        DisableRoute(ip, gw);
      // update and add new mapping
      gw = next_gw;
      log::info(logcat, "add route {} via {}", ip, gw);
      EnableRoute(ip, gw);
    }
    else
      gw = net::ipv4addr_t{};
  }

  void
  RoutePoker::DisableRoute(net::ipv4addr_t ip, net::ipv4addr_t gateway)
  {
    if (ip.n and gateway.n and IsEnabled())
    {
      vpn::IRouteManager& route = m_Router->GetVPNPlatform()->RouteManager();
      route.DelRoute(ip, gateway);
    }
  }

  void
  RoutePoker::EnableRoute(net::ipv4addr_t ip, net::ipv4addr_t gateway)
  {
    if (ip.n and gateway.n and IsEnabled())
    {
      vpn::IRouteManager& route = m_Router->GetVPNPlatform()->RouteManager();
      route.AddRoute(ip, gateway);
    }
  }

  void
  RoutePoker::DelRoute(net::ipv4addr_t ip)
  {
    const auto itr = m_PokedRoutes.find(ip);
    if (itr == m_PokedRoutes.end())
      return;
    log::info(logcat, "del route {} via {}", itr->first, itr->second);
    DisableRoute(itr->first, itr->second);
    m_PokedRoutes.erase(itr);
  }

  runtime::Task<void>
  RoutePoker::RunLoop(EventLoop_ptr loop, runtime::Actor& logic, std::weak_ptr<RoutePoker> self)
  {
    auto repeater = loop->make_repeater();
    repeater->start(100ms);
    while (co_await repeater->Wait())
    {
      if (not co_await logic.invoke([&self]() -> runtime::Task<bool> {
            if (auto ptr = self.lock())
            {
              co_await ptr->Update();
              co_return true;
            }
            co_return false;
          }))
        co_return;
      if (not loop->running())
        co_return;
      co_await loop->schedule();
    }
  }

  void
  RoutePoker::Start(AbstractRouter* router)
  {
    m_Router = router;
    if (not IsEnabled())
      return;

    auto& logicActor = m_Router->logicActor();
    m_Router->loop()->spawn(RunLoop(m_Router->loop(), logicActor, weak_from_this()));
  }

  void
  RoutePoker::DeleteAllRoutes()
  {
    auto routes = std::exchange(m_PokedRoutes, {});
    for (const auto& [ip, gateway] : routes)
    {
      log::info(logcat, "del route {} via {}", ip, gateway);
      DisableRoute(ip, gateway);
    }
  }

  void
  RoutePoker::DisableAllRoutes()
  {
    for (const auto& [ip, gateway] : m_PokedRoutes)
    {
      DisableRoute(ip, gateway);
    }
  }

  void
  RoutePoker::RefreshAllRoutes()
  {
    for (const auto& item : m_PokedRoutes)
      AddRoute(item.first);
  }

  RoutePoker::~RoutePoker()
  {
    if (not m_Router or not m_Router->GetVPNPlatform())
      return;

    auto& route = m_Router->GetVPNPlatform()->RouteManager();
    for (const auto& [ip, gateway] : m_PokedRoutes)
    {
      if (gateway.n and ip.n)
        route.DelRoute(ip, gateway);
    }
    route.DelBlackhole();
  }

  bool
  RoutePoker::IsEnabled() const
  {
    if (not m_Router)
      throw std::runtime_error{"Attempting to use RoutePoker before calling Init"};
    if (m_Router->IsServiceNode())
      return false;
    if (const auto& conf = m_Router->GetConfig())
      return conf->network.m_EnableRoutePoker;

    throw std::runtime_error{"Attempting to use RoutePoker with router with no config set"};
  }

  runtime::Task<void>
  RoutePoker::Update()
  {
    if (not m_Router)
      throw std::runtime_error{"Attempting to use RoutePoker before calling Init"};

    // ensure we have an endpoint
    auto ep = m_Router->hiddenServiceContext().GetDefault();
    if (ep == nullptr)
      co_return;
    // ensure we have a vpn platform
    auto* platform = m_Router->GetVPNPlatform();
    if (platform == nullptr)
      co_return;
    // ensure we have a vpn interface
    auto* vpn = ep->GetVPNInterface();
    if (vpn == nullptr)
      co_return;

    auto& route = platform->RouteManager();

    // get current gateways, assume sorted by lowest metric first
    auto gateways = route.GetGatewaysNotOnInterface(*vpn);
    std::optional<net::ipv4addr_t> next_gw;
    for (auto& gateway : gateways)
    {
      if (auto* gw_ptr = std::get_if<net::ipv4addr_t>(&gateway))
      {
        next_gw = *gw_ptr;
        break;
      }
    }

    // update current gateway and apply state changes as needed
    if (m_CurrentGateway != next_gw)
    {
      if (next_gw and m_CurrentGateway)
      {
        log::info(logcat, "default gateway changed from {} to {}", *m_CurrentGateway, *next_gw);
        m_CurrentGateway = next_gw;
        m_Router->Thaw();
        RefreshAllRoutes();
      }
      else if (m_CurrentGateway)
      {
        log::warning(logcat, "default gateway {} has gone away", *m_CurrentGateway);
        m_CurrentGateway = next_gw;
        m_Router->Freeze();
      }
      else  // next_gw and not m_CurrentGateway
      {
        log::info(logcat, "default gateway found at {}", *next_gw);
        m_CurrentGateway = next_gw;
      }
    }
    else if (m_Router->HasClientExit())
      co_await Up();
  }

  void
  RoutePoker::SetDNSMode(bool exit_mode_on) const
  {
    auto ep = m_Router->hiddenServiceContext().GetDefault();
    if (not ep)
      return;
    if (auto dns_server = ep->DNS())
      dns_server->SetDNSMode(exit_mode_on);
  }

  runtime::Task<void>
  RoutePoker::Up()
  {
    auto self = shared_from_this();
    auto& logicActor = m_Router->logicActor();
    bool need_routes = false;
    if (not co_await logicActor.invoke([this, &need_routes] {
          const bool was_up = m_up;
          m_up = true;
          if (not was_up)
          {
            if (not IsEnabled())
            {
              log::warning(logcat, "RoutePoker coming up, but route poking is disabled by config");
            }
            else if (not m_CurrentGateway)
            {
              log::warning(logcat, "RokerPoker came up, but we don't know of a gateway!");
            }
            else
            {
              log::info(logcat, "RoutePoker coming up; poking routes");
              need_routes = true;
              return true;
            }
            SetDNSMode(true);
          }
          return true;
        }))
      co_return;

    if (not need_routes)
      co_return;

    auto peers = co_await m_Router->GetPeers(false);
    co_await logicActor.invoke([this, &peers] {
      if (not m_up)
        return;

      vpn::IRouteManager& route = m_Router->GetVPNPlatform()->RouteManager();

      // black hole all routes if enabled
      if (m_Router->GetConfig()->network.m_BlackholeRoutes)
        route.AddBlackhole();

      // explicit route pokes for first hops
      for (const auto& peer : peers)
        AddRoute(peer.remoteAddr.getIPv4());
      // add default route
      const auto ep = m_Router->hiddenServiceContext().GetDefault();
      if (auto* vpn = ep->GetVPNInterface())
        route.AddDefaultRouteViaInterface(*vpn);
      log::info(logcat, "route poker up");
      SetDNSMode(true);
    });
  }

  runtime::Task<void>
  RoutePoker::Down()
  {
    auto self = shared_from_this();
    auto& logicActor = m_Router->logicActor();
    bool was_up = false;
    if (not co_await logicActor.invoke([this, &was_up] {
          was_up = m_up;
          m_up = false;
          return true;
        }))
      co_return;

    auto peers = co_await m_Router->GetPeers(false);
    co_await logicActor.invoke([this, &peers, &was_up] {
      // unpoke routes for first hops
      for (const auto& peer : peers)
        DelRoute(peer.remoteAddr.getIPv4());

      // remove default route
      if (IsEnabled() and was_up)
      {
        vpn::IRouteManager& route = m_Router->GetVPNPlatform()->RouteManager();
        const auto ep = m_Router->hiddenServiceContext().GetDefault();
        if (auto* vpn = ep->GetVPNInterface())
          route.DelDefaultRouteViaInterface(*vpn);

        // delete route blackhole
        route.DelBlackhole();
        log::info(logcat, "route poker down");
      }
      if (was_up)
        SetDNSMode(false);
    });
  }

  size_t
  RoutePoker::PokedRouteCount() const noexcept
  {
    return m_PokedRoutes.size();
  }

}  // namespace llarp
