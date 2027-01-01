#include <mocks/mock_link.hpp>

namespace mocks
{
  llarp::runtime::Task<void>
  MockLinkSession::Pump()
  {
    co_return;
  }

  llarp::runtime::Task<void>
  MockLinkSession::Tick(llarp_time_t)
  {
    co_return;
  }

  llarp::runtime::Task<llarp::ILinkSession::DeliveryStatus>
  MockLinkSession::SendMessageBuffer(Message_t, uint16_t)
  {
    co_return DeliveryStatus::eDeliverySuccess;
  }

  llarp::runtime::Task<void>
  MockLinkSession::Start()
  {
    co_return;
  }

  llarp::runtime::Task<void>
  MockLinkSession::Close()
  {
    established = false;
    ready = false;
    co_return;
  }

  llarp::runtime::Task<bool>
  MockLinkSession::SendKeepAlive()
  {
    co_return true;
  }

  bool
  MockLinkSession::IsEstablished() const
  {
    return established;
  }

  bool
  MockLinkSession::IsReady() const
  {
    return ready;
  }

  bool
  MockLinkSession::TimedOut(llarp_time_t) const
  {
    return false;
  }

  llarp::PubKey
  MockLinkSession::GetPubKey() const
  {
    return peer_pubkey;
  }

  bool
  MockLinkSession::IsInbound() const
  {
    return inbound;
  }

  const llarp::SockAddr&
  MockLinkSession::GetRemoteEndpoint() const
  {
    return remote_endpoint;
  }

  llarp::RouterContact
  MockLinkSession::GetRemoteRC() const
  {
    return remote_rc;
  }

  size_t
  MockLinkSession::SendQueueBacklog() const
  {
    return 0;
  }

  llarp::ILinkLayer*
  MockLinkSession::GetLinkLayer() const
  {
    return parent_link;
  }

  llarp::runtime::Task<bool>
  MockLinkSession::RenegotiateSession()
  {
    co_return true;
  }

  bool
  MockLinkSession::ShouldPing() const
  {
    return false;
  }

  llarp::SessionStats
  MockLinkSession::GetSessionStats() const
  {
    return {};
  }

  llarp::runtime::Task<void>
  MockLinkSession::HandlePlaintext()
  {
    co_return;
  }

  llarp::LinkLayer_ptr
  MockLinkManager::GetCompatibleLink(const llarp::RouterContact&) const
  {
    if (not outbound_links.empty())
      return outbound_links.front();
    return nullptr;
  }

  llarp::IOutboundSessionMaker*
  MockLinkManager::GetSessionMaker() const
  {
    return session_maker;
  }

  llarp::runtime::Task<llarp::ILinkSession::DeliveryStatus>
  MockLinkManager::SendTo(
      llarp::RouterID remote, llarp::ILinkSession::Message_t buf, uint16_t priority)
  {
    sent_messages.push_back(
        SentRecord{.remote = remote, .payload = std::move(buf), .priority = priority});
    co_return send_status;
  }

  llarp::runtime::Task<bool>
  MockLinkManager::HasSessionTo(llarp::RouterID remote) const
  {
    co_return session_is_client.contains(remote);
  }

  llarp::runtime::Task<bool>
  MockLinkManager::HasOutboundSessionTo(llarp::RouterID remote) const
  {
    co_return outbound_sessions.contains(remote);
  }

  llarp::runtime::Task<std::optional<bool>>
  MockLinkManager::SessionIsClient(llarp::RouterID remote) const
  {
    const auto it = session_is_client.find(remote);
    if (it == session_is_client.end())
      co_return std::nullopt;
    co_return it->second;
  }

  llarp::runtime::Task<void>
  MockLinkManager::PumpLinks()
  {
    ++pump_count;
    co_return;
  }

  void
  MockLinkManager::AddLink(llarp::LinkLayer_ptr link, bool inbound)
  {
    if (inbound)
      inbound_links.push_back(std::move(link));
    else
      outbound_links.push_back(std::move(link));
  }

  bool
  MockLinkManager::StartLinks()
  {
    return start_links_result;
  }

  void
  MockLinkManager::Stop()
  {
    ++stop_count;
  }

  llarp::runtime::Task<void>
  MockLinkManager::PersistSessionUntil(llarp::RouterID remote, llarp_time_t until)
  {
    persisted_until[remote] = until;
    co_return;
  }

  llarp::runtime::Task<std::vector<llarp::PeerInfo>>
  MockLinkManager::GetPeers(bool) const
  {
    std::vector<llarp::PeerInfo> peers;
    peers.reserve(connected_routers.size());
    for (const auto& [id, rc] : connected_routers)
    {
      llarp::PeerInfo info{};
      info.rc = rc;
      info.established = true;
      info.isOutbound = outbound_sessions.contains(id);
      peers.push_back(std::move(info));
    }
    co_return peers;
  }

  void
  MockLinkManager::ForEachInboundLink(std::function<void(llarp::LinkLayer_ptr)> visit) const
  {
    for (const auto& link : inbound_links)
      visit(link);
  }

  void
  MockLinkManager::ForEachOutboundLink(std::function<void(llarp::LinkLayer_ptr)> visit) const
  {
    for (const auto& link : outbound_links)
      visit(link);
  }

  llarp::runtime::Task<void>
  MockLinkManager::DeregisterPeer(llarp::RouterID remote)
  {
    deregistered_peers.push_back(remote);
    session_is_client.erase(remote);
    outbound_sessions.erase(remote);
    connected_routers.erase(remote);
    persisted_until.erase(remote);
    co_return;
  }

  llarp::runtime::Task<size_t>
  MockLinkManager::NumberOfConnectedRouters() const
  {
    co_return CachedConnectedRouters();
  }

  llarp::runtime::Task<size_t>
  MockLinkManager::NumberOfConnectedClients() const
  {
    co_return CachedConnectedClients();
  }

  size_t
  MockLinkManager::CachedConnectedRouters() const
  {
    size_t n = 0;
    for (const auto& [id, is_client] : session_is_client)
    {
      if (not is_client)
        ++n;
    }
    return n;
  }

  size_t
  MockLinkManager::CachedConnectedClients() const
  {
    size_t n = 0;
    for (const auto& [id, is_client] : session_is_client)
    {
      if (is_client)
        ++n;
    }
    return n;
  }

  llarp::runtime::Task<size_t>
  MockLinkManager::NumberOfPendingConnections() const
  {
    co_return pending_connections;
  }

  llarp::runtime::Task<std::optional<llarp::RouterContact>>
  MockLinkManager::GetRandomConnectedRouter() const
  {
    if (connected_routers.empty())
      co_return std::nullopt;
    co_return connected_routers.begin()->second;
  }

  llarp::runtime::Task<void>
  MockLinkManager::CheckPersistingSessions(llarp_time_t)
  {
    ++check_persisting_count;
    co_return;
  }
}  // namespace mocks
