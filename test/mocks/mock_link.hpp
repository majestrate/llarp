#pragma once

#include <llarp/link/i_link_manager.hpp>
#include <llarp/router_contact.hpp>

#include <unordered_map>
#include <unordered_set>
#include <vector>

namespace mocks
{
  struct MockLinkSession : public llarp::ILinkSession
  {
    llarp::PubKey peer_pubkey{};
    llarp::RouterContact remote_rc{};
    llarp::SockAddr remote_endpoint{"127.0.0.1:1090"};
    bool established{true};
    bool ready{true};
    bool inbound{true};
    llarp::ILinkLayer* parent_link{nullptr};

    llarp::runtime::Task<void>
    Pump() override;

    llarp::runtime::Task<void>
    Tick(llarp_time_t now) override;

    llarp::runtime::Task<DeliveryStatus>
    SendMessageBuffer(Message_t msg, uint16_t priority = 0) override;

    llarp::runtime::Task<void>
    Start() override;

    llarp::runtime::Task<void>
    Close() override;

    llarp::runtime::Task<bool>
    SendKeepAlive() override;

    bool
    IsEstablished() const override;

    bool
    IsReady() const override;

    bool
    TimedOut(llarp_time_t now) const override;

    llarp::PubKey
    GetPubKey() const override;

    bool
    IsInbound() const override;

    const llarp::SockAddr&
    GetRemoteEndpoint() const override;

    llarp::RouterContact
    GetRemoteRC() const override;

    size_t
    SendQueueBacklog() const override;

    llarp::ILinkLayer*
    GetLinkLayer() const override;

    llarp::runtime::Task<bool>
    RenegotiateSession() override;

    bool
    ShouldPing() const override;

    llarp::SessionStats
    GetSessionStats() const override;

    llarp::runtime::Task<void>
    HandlePlaintext() override;
  };

  struct MockLinkManager : public llarp::ILinkManager
  {
    struct SentRecord
    {
      llarp::RouterID remote;
      llarp::ILinkSession::Message_t payload;
      uint16_t priority;
    };

    llarp::IOutboundSessionMaker* session_maker{nullptr};
    llarp::ILinkSession::DeliveryStatus send_status{
        llarp::ILinkSession::DeliveryStatus::eDeliverySuccess};
    bool start_links_result{true};

    std::vector<llarp::LinkLayer_ptr> inbound_links;
    std::vector<llarp::LinkLayer_ptr> outbound_links;
    std::unordered_set<llarp::RouterID> outbound_sessions;
    std::unordered_map<llarp::RouterID, bool> session_is_client;
    std::unordered_map<llarp::RouterID, llarp::RouterContact> connected_routers;
    std::unordered_map<llarp::RouterID, llarp_time_t> persisted_until;
    std::vector<SentRecord> sent_messages;
    std::vector<llarp::RouterID> deregistered_peers;
    size_t pump_count{0};
    size_t stop_count{0};
    size_t check_persisting_count{0};
    size_t pending_connections{0};

    llarp::LinkLayer_ptr
    GetCompatibleLink(const llarp::RouterContact& rc) const override;

    llarp::IOutboundSessionMaker*
    GetSessionMaker() const override;

    llarp::runtime::Task<llarp::ILinkSession::DeliveryStatus>
    SendTo(
        llarp::RouterID remote,
        llarp::ILinkSession::Message_t buf,
        uint16_t priority = 0) override;

    llarp::runtime::Task<bool>
    HasSessionTo(llarp::RouterID remote) const override;

    llarp::runtime::Task<bool>
    HasOutboundSessionTo(llarp::RouterID remote) const override;

    llarp::runtime::Task<std::optional<bool>>
    SessionIsClient(llarp::RouterID remote) const override;

    llarp::runtime::Task<void>
    PumpLinks() override;

    void
    AddLink(llarp::LinkLayer_ptr link, bool inbound = false) override;

    bool
    StartLinks() override;

    void
    Stop() override;

    llarp::runtime::Task<void>
    PersistSessionUntil(llarp::RouterID remote, llarp_time_t until) override;

    llarp::runtime::Task<std::vector<llarp::PeerInfo>>
    GetPeers(bool randomize = false) const override;

    void
    ForEachInboundLink(std::function<void(llarp::LinkLayer_ptr)> visit) const override;

    void
    ForEachOutboundLink(std::function<void(llarp::LinkLayer_ptr)> visit) const override;

    llarp::runtime::Task<void>
    DeregisterPeer(llarp::RouterID remote) override;

    llarp::runtime::Task<size_t>
    NumberOfConnectedRouters() const override;

    llarp::runtime::Task<size_t>
    NumberOfConnectedClients() const override;

    size_t
    CachedConnectedRouters() const override;

    size_t
    CachedConnectedClients() const override;

    llarp::runtime::Task<size_t>
    NumberOfPendingConnections() const override;

    llarp::runtime::Task<std::optional<llarp::RouterContact>>
    GetRandomConnectedRouter() const override;

    llarp::runtime::Task<void>
    CheckPersistingSessions(llarp_time_t now) override;
  };
}  // namespace mocks
