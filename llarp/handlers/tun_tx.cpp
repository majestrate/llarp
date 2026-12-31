#include <llarp/handlers/tun_tx.hpp>

#include <llarp/handlers/tun_addr_map.hpp>
#include <llarp/router/abstractrouter.hpp>
#include <llarp/router/route_poker.hpp>
#include <llarp/runtime/actor.hpp>
#include <llarp/service/endpoint.hpp>
#include <llarp/service/endpoint_exit.hpp>
#include <llarp/service/endpoint_sessions.hpp>
#include <llarp/service/outbound_context.hpp>
#include <llarp/util/logging.hpp>
#include <llarp/vpn/packet_router.hpp>

#include <utility>

namespace llarp::handlers::tun
{
  static auto logcat = log::Cat("tun");

  void
  TX::QueueIPPacket(
      runtime::Actor& actor,
      std::weak_ptr<void> ownerWeak,
      std::shared_ptr<vpn::PacketRouter> pktRouter,
      net::IPPacket pkt)
  {
    pendingUserPackets.tryPushBack(std::move(pkt));
    if (not userPacketDrainScheduled.exchange(true, std::memory_order_seq_cst))
    {
      actor.dispatch(
          [this, &actor, weak = std::move(ownerWeak), router = std::move(pktRouter)]() mutable
              -> runtime::Task<void> {
            auto self = weak.lock();
            if (not self)
              co_return;
            co_await DrainUserPacketsAsync(actor, std::move(self), std::move(router));
          });
    }
  }

  runtime::Task<void>
  TX::DrainUserPacketsAsync(
      runtime::Actor& actor,
      std::shared_ptr<void> ownerKeepalive,
      std::shared_ptr<vpn::PacketRouter> pktRouter)
  {
    (void)ownerKeepalive;
    co_await actor.invoke([this, &pktRouter]() {
      while (true)
      {
        while (auto maybe = pendingUserPackets.tryPopFront())
          pktRouter->HandleIPPacket(std::move(*maybe));

        userPacketDrainScheduled.store(false, std::memory_order_seq_cst);
        if (pendingUserPackets.empty())
          return;
        if (userPacketDrainScheduled.exchange(true, std::memory_order_seq_cst))
          return;
      }
    });
  }

  void
  TX::HandleGotUserPacket(
      net::IPPacket pkt,
      service::Endpoint& endpoint,
      AddressMap& addrMap,
      std::weak_ptr<void> ownerWeak,
      const Callbacks& callbacks)
  {
    auto& ownActor = endpoint.actor();
    net::ipv6addr_t dst{}, src{};
    if (pkt.IsV4())
    {
      dst = pkt.dst4to6();
      src = pkt.src4to6();
    }
    else
    {
      dst = pkt.dstv6();
      src = pkt.srcv6();
    }

    if (endpoint.Exit().enabled and pkt.IsV4())
      dst = net::ExpandV4(net::TruncateV6(dst));

    auto itr = addrMap.ipToAddr.find(dst);
    if (itr == addrMap.ipToAddr.end())
    {
      service::Address addr{};
      if (auto maybe = callbacks.obtainExitAddress(dst))
        addr = *maybe;
      else
      {
        if (const auto icmp = pkt.MakeICMPUnreachable())
          callbacks.writeICMPUnreachable(icmp->ConstBuffer(), dst, src);
        return;
      }
      const bool bringRoutePokerUp = not endpoint.HasFlowToService(addr);
      pkt.ZeroSourceAddress();
      endpoint.MarkAddressOutbound(addr);
      auto [pendingItr, started] = pendingExitSends.try_emplace(addr);
      pendingItr->second.bringRoutePokerUp =
          pendingItr->second.bringRoutePokerUp or bringRoutePokerUp;
      if (pendingItr->second.packets.size() >= MaxPendingPacketsPerDest)
        pendingItr->second.packets.pop_front();
      pendingItr->second.packets.emplace_back(std::move(pkt));
      if (started)
      {
        const auto timeout = callbacks.alignmentTimeout();
        ownActor.dispatch(
            [this, &endpoint, weak = std::move(ownerWeak), addr, timeout]() mutable
                -> runtime::Task<void> {
              auto self = weak.lock();
              if (not self)
                co_return;
              co_await SendPacketToExitAsync(addr, endpoint, std::move(self), timeout);
            });
      }
      return;
    }

    std::variant<service::Address, RouterID> to;
    service::ProtocolType type{};
    if (addrMap.IsSNode(itr->second))
    {
      to = RouterID{itr->second};
      type = service::ProtocolType::TrafficV4;
    }
    else
    {
      to = service::Address{itr->second};
      type = endpoint.Exit().enabled and src != addrMap.ourIP and src != addrMap.ourIPv6
          ? service::ProtocolType::Exit
          : pkt.ServiceProtocol();
    }

    if (type != service::ProtocolType::Exit)
    {
      if (pkt.IsV4())
        pkt.UpdateIPv4Address({0}, {0});
      else
        pkt.UpdateIPv6Address({0}, {0});
    }

    if (auto maybe = endpoint.GetBestConvoTagFor(to))
    {
      auto raw = pkt.steal();
      if (callbacks.sendToOrQueue(*maybe, raw, type))
      {
        callbacks.markIPActive(dst);
        return;
      }
      pkt = net::IPPacket{std::move(raw)};
    }

    auto [pendingItr, started] = pendingEnsureSends.try_emplace(to);
    if (pendingItr->second.size() >= MaxPendingPacketsPerDest)
      pendingItr->second.pop_front();
    pendingItr->second.push_back(
        PendingEnsureSend{.pkt = std::move(pkt), .type = type, .dst = dst});
    if (started)
    {
      ownActor.dispatch(
          [this, &endpoint, weak = std::move(ownerWeak), to, cbs = callbacks]() mutable
              -> runtime::Task<void> {
            auto self = weak.lock();
            if (not self)
              co_return;
            co_await EnsureAndSendPacketAsync(to, endpoint, std::move(self), std::move(cbs));
          });
    }
  }

  runtime::Task<void>
  TX::SendPacketToExitAsync(
      service::Address addr,
      service::Endpoint& endpoint,
      std::shared_ptr<void> ownerKeepalive,
      llarp_time_t timeout)
  {
    (void)ownerKeepalive;
    const bool ensured = (co_await endpoint.EnsurePathToService(addr, timeout)) != nullptr;
    auto& ownActor = endpoint.actor();

    auto findReadySession = [&endpoint, &addr]() -> service::OutboundContext* {
      auto [first, last] = endpoint.SessionState().remoteSessions.equal_range(addr);
      for (auto itr = first; itr != last; ++itr)
      {
        if (itr->second and itr->second->ReadyToSend())
          return itr->second.get();
      }
      return nullptr;
    };

    std::optional<PendingExitSend> pending;
    co_await ownActor.invoke([this, &addr, ensured, &pending, &findReadySession]() {
      auto itr = pendingExitSends.find(addr);
      if (itr == pendingExitSends.end())
        return;
      auto taken = std::move(itr->second);
      pendingExitSends.erase(itr);
      if (not ensured)
      {
        log::warning(
            logcat,
            "cannot ensure path to exit {} so we drop {} packets",
            addr,
            taken.packets.size());
        return;
      }
      if (taken.bringRoutePokerUp)
      {
        pending = std::move(taken);
        return;
      }
      auto* liveCtx = findReadySession();
      if (not liveCtx)
      {
        log::warning(
            logcat,
            "exit session to {} gone before sending, dropping {} packets",
            addr,
            taken.packets.size());
        return;
      }
      for (auto& pkt : taken.packets)
        liveCtx->SendPacketToRemote(pkt.steal(), service::ProtocolType::Exit);
    });
    if (not pending)
      co_return;

    co_await endpoint.Router()->routePoker()->Up();
    co_await ownActor.invoke([&addr, &pending, &findReadySession]() {
      auto* liveCtx = findReadySession();
      if (not liveCtx)
      {
        log::warning(
            logcat,
            "exit session to {} gone after RoutePoker::Up(), dropping {} packets",
            addr,
            pending->packets.size());
        return;
      }
      for (auto& pkt : pending->packets)
        liveCtx->SendPacketToRemote(pkt.steal(), service::ProtocolType::Exit);
    });
  }

  runtime::Task<void>
  TX::EnsureAndSendPacketAsync(
      std::variant<service::Address, RouterID> to,
      service::Endpoint& endpoint,
      std::shared_ptr<void> ownerKeepalive,
      Callbacks callbacks)
  {
    (void)ownerKeepalive;
    auto maybe = co_await endpoint.EnsurePathTo(to, callbacks.alignmentTimeout());
    auto& ownActor = endpoint.actor();
    co_await ownActor.invoke([this, &endpoint, &to, &maybe, &callbacks]() {
      auto itr = pendingEnsureSends.find(to);
      if (itr == pendingEnsureSends.end())
        return;
      auto queue = std::move(itr->second);
      pendingEnsureSends.erase(itr);
      if (not maybe)
        maybe = endpoint.GetBestConvoTagFor(to);
      if (not maybe)
      {
        var::visit(
            [&callbacks, count = queue.size()](auto&& addr) {
              log::warning(
                  logcat,
                  "{} failed to ensure path to {} no convo tag found, dropping {} packets",
                  callbacks.name(),
                  addr,
                  count);
            },
            to);
        return;
      }
      for (auto& item : queue)
      {
        auto raw = item.pkt.steal();
        if (callbacks.sendToOrQueue(*maybe, raw, item.type))
        {
          callbacks.markIPActive(item.dst);
        }
        else
        {
          var::visit(
              [&callbacks](auto&& addr) {
                log::warning(
                    logcat,
                    "{} failed to send to {}, SendToOrQueue failed",
                    callbacks.name(),
                    addr);
              },
              to);
        }
      }
    });
  }

}  // namespace llarp::handlers::tun
