#pragma once

#include <llarp/link/server.hpp>
#include <llarp/util/types.hpp>

#include <functional>
#include <optional>
#include <vector>

namespace llarp
{
  struct RouterContact;
  struct ILinkSession;
  struct IOutboundSessionMaker;
  struct RouterID;

  struct ILinkManager
  {
    virtual ~ILinkManager() = default;

    virtual LinkLayer_ptr
    GetCompatibleLink(const RouterContact& rc) const = 0;

    virtual IOutboundSessionMaker*
    GetSessionMaker() const = 0;

    struct SessionLookupResult
    {
      LinkLayer_ptr link;
      std::optional<bool> is_client = std::nullopt;
    };

    virtual runtime::Task<ILinkSession::DeliveryStatus>
    SendTo(RouterID remote, ILinkSession::Message_t buf, uint16_t priority = 0) = 0;

    virtual runtime::Task<void>
    SendBatchNoWait(RouterID remote, std::vector<ILinkLayer::OutboundMessageItem> batch)
    {
      for (auto& item : batch)
        co_await SendTo(remote, std::move(item.message), item.priority);
    }

    virtual runtime::Task<SessionLookupResult>
    LookupSession(RouterID remote) const
    {
      SessionLookupResult res{};
      res.is_client = co_await SessionIsClient(remote);
      if (co_await HasSessionTo(remote))
      {
        ForEachOutboundLink([&](LinkLayer_ptr link) {
          if (not res.link)
            res.link = std::move(link);
        });
      }
      co_return res;
    }

    virtual runtime::Task<bool>
    HasSessionTo(RouterID remote) const = 0;

    // it is fine to have both an inbound and outbound session with
    // another relay, and is useful for network testing.  This test
    // is more specific for use with "should we connect outbound?"
    virtual runtime::Task<bool>
    HasOutboundSessionTo(RouterID remote) const = 0;

    /// return true if the session with this pubkey is a client
    /// return false if the session with this pubkey is a router
    /// return std::nullopt we have no session with this pubkey
    virtual runtime::Task<std::optional<bool>>
    SessionIsClient(RouterID remote) const = 0;

    virtual runtime::Task<void>
    PumpLinks() = 0;

    virtual void
    TriggerPumpLinks()
    {}

    virtual void
    AddLink(LinkLayer_ptr link, bool inbound = false) = 0;

    virtual bool
    StartLinks() = 0;

    virtual void
    Stop() = 0;

    virtual runtime::Task<void>
    PersistSessionUntil(RouterID remote, llarp_time_t until) = 0;

    virtual runtime::Task<std::vector<PeerInfo>>
    GetPeers(bool randomize = false) const = 0;

    virtual void
    ForEachInboundLink(std::function<void(LinkLayer_ptr)> visit) const = 0;

    virtual void
    ForEachOutboundLink(std::function<void(LinkLayer_ptr)> visit) const = 0;

    /// close all connections to this peer
    /// remove all link layer commits
    virtual runtime::Task<void>
    DeregisterPeer(RouterID remote) = 0;

    virtual runtime::Task<size_t>
    NumberOfConnectedRouters() const = 0;

    virtual runtime::Task<size_t>
    NumberOfConnectedClients() const = 0;

    virtual size_t
    CachedConnectedRouters() const = 0;

    virtual size_t
    CachedConnectedClients() const = 0;

    virtual runtime::Task<size_t>
    NumberOfPendingConnections() const = 0;

    virtual runtime::Task<std::optional<RouterContact>>
    GetRandomConnectedRouter() const = 0;

    virtual runtime::Task<void>
    CheckPersistingSessions(llarp_time_t now) = 0;
  };

}  // namespace llarp
