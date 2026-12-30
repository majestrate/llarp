#include <llarp/util/alloc.h>
#include <llarp/link/link_manager.hpp>

#include <llarp/crypto/crypto.hpp>
#include <llarp/router/i_outbound_session_maker.hpp>
#include <llarp/util/logging.hpp>

#include <algorithm>
#include <set>

namespace llarp
{
  static auto logcat = log::Cat("link-layer");

  LinkLayer_ptr
  LinkManager::GetCompatibleLink(const RouterContact& rc) const
  {
    if (stopping)
      return nullptr;

    for (auto& link : outboundLinks)
    {
      // TODO: may want to add some memory of session failures for a given
      //      router on a given link and not return that link here for a
      //      duration
      if (not link->IsCompatable(rc))
        continue;

      return link;
    }

    return nullptr;
  }

  IOutboundSessionMaker*
  LinkManager::GetSessionMaker() const
  {
    return _sessionMaker;
  }

  runtime::Task<ILinkSession::DeliveryStatus>
  LinkManager::SendTo(RouterID remote, ILinkSession::Message_t buf, uint16_t priority)
  {
    if (stopping)
      co_return ILinkSession::DeliveryStatus::eDeliveryDropped;

    auto link = co_await GetLinkWithSessionTo(remote);
    if (link == nullptr)
      co_return ILinkSession::DeliveryStatus::eDeliveryDropped;

    co_return co_await link->SendTo(remote, std::move(buf), priority);
  }

  runtime::Task<void>
  LinkManager::SendBatchNoWait(RouterID remote, std::vector<ILinkLayer::OutboundMessageItem> batch)
  {
    if (stopping || batch.empty())
      co_return;

    auto link = co_await GetLinkWithSessionTo(remote);
    if (link == nullptr)
      co_return;

    co_await link->SendBatchNoWait(remote, std::move(batch));
  }

  runtime::Task<ILinkManager::SessionLookupResult>
  LinkManager::LookupSession(RouterID remote) const
  {
    SessionLookupResult res{};
    if (stopping)
      co_return res;

    bool has_outbound = false;
    for (const auto& link : outboundLinks)
    {
      auto lookup = co_await link->LookupSession(remote);
      if (lookup.has_session)
      {
        has_outbound = true;
        if (not res.link)
          res.link = link;
        res.sessions.insert(
            res.sessions.end(),
            std::make_move_iterator(lookup.sessions.begin()),
            std::make_move_iterator(lookup.sessions.end()));
      }
    }
    for (const auto& link : inboundLinks)
    {
      auto lookup = co_await link->LookupSession(remote);
      if (not res.is_client.has_value() and lookup.is_client.has_value())
        res.is_client = lookup.is_client;
      if (lookup.has_session)
      {
        if (not res.link)
          res.link = link;
        res.sessions.insert(
            res.sessions.end(),
            std::make_move_iterator(lookup.sessions.begin()),
            std::make_move_iterator(lookup.sessions.end()));
      }
    }
    if (not res.is_client.has_value() and has_outbound)
      res.is_client = false;
    co_return res;
  }

  runtime::Task<bool>
  LinkManager::HasSessionTo(RouterID remote) const
  {
    co_return (co_await GetLinkWithSessionTo(remote)) != nullptr;
  }

  runtime::Task<bool>
  LinkManager::HasOutboundSessionTo(RouterID remote) const
  {
    for (const auto& link : outboundLinks)
    {
      if (co_await link->HasSessionTo(remote))
        co_return true;
    }
    co_return false;
  }

  runtime::Task<std::optional<bool>>
  LinkManager::SessionIsClient(RouterID remote) const
  {
    for (const auto& link : inboundLinks)
    {
      if (auto maybe = co_await link->SessionIsClient(remote))
        co_return maybe;
    }
    if (co_await HasOutboundSessionTo(remote))
      co_return false;
    co_return std::nullopt;
  }

  runtime::Task<void>
  LinkManager::DeregisterPeer(RouterID remote)
  {
    {
      util::Lock l(_mutex);
      m_PersistingSessions.erase(remote);
    }
    for (const auto& link : inboundLinks)
    {
      co_await link->CloseSessionTo(remote);
    }
    for (const auto& link : outboundLinks)
    {
      co_await link->CloseSessionTo(remote);
    }
    log::info(logcat, "{} has been de-registered", remote);
  }

  runtime::Task<void>
  LinkManager::PumpLinks()
  {
    if (stopping)
      co_return;
    log::debug(logcat, "LinkManager::PumpLinks");
    for (const auto& link : inboundLinks)
    {
      if (stopping or not link->actor().running())
        continue;
      try
      {
        co_await link->Pump();
      }
      catch (const runtime::ActorNotRunning& e)
      {
        log::debug(logcat, "inbound link stopped during PumpLinks: {}", e.what());
      }
    }
    for (const auto& link : outboundLinks)
    {
      if (stopping or not link->actor().running())
        continue;
      try
      {
        co_await link->Pump();
      }
      catch (const runtime::ActorNotRunning& e)
      {
        log::debug(logcat, "outbound link stopped during PumpLinks: {}", e.what());
      }
    }
  }

  void
  LinkManager::TriggerPumpLinks()
  {
    if (stopping)
      return;
    for (const auto& link : inboundLinks)
      link->TriggerPump();
    for (const auto& link : outboundLinks)
      link->TriggerPump();
  }

  void
  LinkManager::AddLink(LinkLayer_ptr link, bool inbound)
  {
    util::Lock l(_mutex);

    if (inbound)
    {
      inboundLinks.emplace(link);
    }
    else
    {
      outboundLinks.emplace(link);
    }
  }

  bool
  LinkManager::StartLinks()
  {
    log::info(logcat, "starting {} outbound links", outboundLinks.size());
    for (const auto& link : outboundLinks)
    {
      if (!link->Start())
      {
        log::warning(logcat, "outbound link '{}' failed to start", link->Name());
        return false;
      }
      log::debug(logcat, "Outbound Link {} started", link->Name());
    }

    if (inboundLinks.size())
    {
      log::info(logcat, "starting {} inbound links", inboundLinks.size());
      for (const auto& link : inboundLinks)
      {
        if (!link->Start())
        {
          log::warning(logcat, "Link {} failed to start", link->Name());
          return false;
        }
        log::debug(logcat, "Inbound Link {} started", link->Name());
      }
    }

    return true;
  }

  void
  LinkManager::Stop()
  {
    if (stopping)
    {
      return;
    }

    util::Lock l(_mutex);

    log::info(logcat, "stopping links");
    stopping = true;

    for (const auto& link : outboundLinks)
      link->Stop();
    for (const auto& link : inboundLinks)
      link->Stop();
  }

  runtime::Task<void>
  LinkManager::PersistSessionUntil(RouterID remote, llarp_time_t until)
  {
    if (stopping)
      co_return;

    {
      util::Lock l(_mutex);
      m_PersistingSessions[remote] = std::max(until, m_PersistingSessions[remote]);
    }
    if (auto maybe = co_await SessionIsClient(remote))
    {
      if (*maybe)
      {
        util::Lock l(_mutex);
        // mark this as a client so we don't try to back connect
        m_Clients.Upsert(remote);
      }
    }
  }

  runtime::Task<std::vector<PeerInfo>>
  LinkManager::GetPeers(bool randomize) const
  {
    std::vector<PeerInfo> peers;
    if (stopping)
      co_return peers;

    for (const auto& link : outboundLinks)
    {
      auto list = co_await link->GetSessions(randomize, true);
      peers.insert(
          peers.end(), std::make_move_iterator(list.begin()), std::make_move_iterator(list.end()));
    }
    for (const auto& link : inboundLinks)
    {
      auto list = co_await link->GetSessions(randomize, false);
      peers.insert(
          peers.end(), std::make_move_iterator(list.begin()), std::make_move_iterator(list.end()));
    }
    co_return peers;
  }

  void
  LinkManager::ForEachInboundLink(std::function<void(LinkLayer_ptr)> visit) const
  {
    for (const auto& link : inboundLinks)
    {
      visit(link);
    }
  }

  void
  LinkManager::ForEachOutboundLink(std::function<void(LinkLayer_ptr)> visit) const
  {
    for (const auto& link : outboundLinks)
    {
      visit(link);
    }
  }

  runtime::Task<size_t>
  LinkManager::NumberOfConnectedRouters() const
  {
    std::set<RouterID> connectedRouters;
    auto peers = co_await GetPeers(false);
    for (const auto& peer : peers)
    {
      if (peer.established && peer.isRelay)
        connectedRouters.insert(peer.pubkey);
    }
    const auto count = connectedRouters.size();
    m_CachedConnectedRouters.store(count, std::memory_order_relaxed);
    co_return count;
  }

  runtime::Task<size_t>
  LinkManager::NumberOfConnectedClients() const
  {
    std::set<RouterID> connectedClients;
    auto peers = co_await GetPeers(false);
    for (const auto& peer : peers)
    {
      if (peer.established && not peer.isRelay)
        connectedClients.insert(peer.pubkey);
    }
    const auto count = connectedClients.size();
    m_CachedConnectedClients.store(count, std::memory_order_relaxed);
    co_return count;
  }

  runtime::Task<size_t>
  LinkManager::NumberOfPendingConnections() const
  {
    size_t pending = 0;
    for (const auto& link : inboundLinks)
    {
      pending += co_await link->NumberOfPendingSessions();
    }

    for (const auto& link : outboundLinks)
    {
      pending += co_await link->NumberOfPendingSessions();
    }

    co_return pending;
  }

  runtime::Task<std::optional<RouterContact>>
  LinkManager::GetRandomConnectedRouter() const
  {
    std::unordered_map<RouterID, RouterContact> connectedRouters;
    auto peers = co_await GetPeers(false);
    for (const auto& peer : peers)
      connectedRouters[peer.pubkey] = peer.rc;

    const auto sz = connectedRouters.size();
    if (sz)
    {
      auto itr = connectedRouters.begin();
      if (sz > 1)
      {
        std::advance(itr, randint() % sz);
      }

      co_return itr->second;
    }

    co_return std::nullopt;
  }

  runtime::Task<void>
  LinkManager::CheckPersistingSessions(llarp_time_t now)
  {
    if (stopping)
      co_return;

    std::vector<std::pair<RouterID, llarp_time_t>> entries;
    {
      util::Lock l(_mutex);
      entries.reserve(m_PersistingSessions.size());
      for (const auto& [remote, until] : m_PersistingSessions)
        entries.emplace_back(remote, until);
    }

    std::vector<RouterID> sessionsNeeded;
    std::vector<RouterID> sessionsClosed;

    for (const auto& [remote, until] : entries)
    {
      if (now < until)
      {
        auto link = co_await GetLinkWithSessionTo(remote);
        if (link)
        {
          co_await link->KeepAliveSessionTo(remote);
        }
        else
        {
          util::Lock l(_mutex);
          if (not m_Clients.Contains(remote))
            sessionsNeeded.push_back(remote);
        }
      }
      else
      {
        util::Lock l(_mutex);
        if (not m_Clients.Contains(remote))
          sessionsClosed.push_back(remote);
      }
    }

    for (const auto& router : sessionsNeeded)
    {
      log::debug(logcat, "ensuring session to {} for previously made commitment", router);
      if (not co_await _sessionMaker->HavePendingSessionTo(router))
        _sessionMaker->MakeSessionTo(router);
    }

    for (const auto& router : sessionsClosed)
    {
      {
        util::Lock l(_mutex);
        m_PersistingSessions.erase(router);
      }
      for (const auto& link : outboundLinks)
        co_await link->CloseSessionTo(router);
    }
  }

  void
  LinkManager::Init(IOutboundSessionMaker* sessionMaker)
  {
    stopping = false;
    _sessionMaker = sessionMaker;
  }

  runtime::Task<LinkLayer_ptr>
  LinkManager::GetLinkWithSessionTo(RouterID remote) const
  {
    if (stopping)
      co_return nullptr;

    for (const auto& link : outboundLinks)
    {
      if (co_await link->HasSessionTo(remote))
      {
        co_return link;
      }
    }
    for (const auto& link : inboundLinks)
    {
      if (co_await link->HasSessionTo(remote))
      {
        co_return link;
      }
    }
    co_return nullptr;
  }

  size_t
  LinkManager::CachedConnectedRouters() const
  {
    return m_CachedConnectedRouters.load(std::memory_order_relaxed);
  }

  size_t
  LinkManager::CachedConnectedClients() const
  {
    return m_CachedConnectedClients.load(std::memory_order_relaxed);
  }

}  // namespace llarp
