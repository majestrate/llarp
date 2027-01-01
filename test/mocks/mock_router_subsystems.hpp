#pragma once

#include <llarp/router/i_outbound_message_handler.hpp>
#include <llarp/router/i_outbound_session_maker.hpp>
#include <llarp/router_id.hpp>

#include <unordered_set>
#include <vector>

namespace mocks
{
  struct MockOutboundMessageHandler : public llarp::IOutboundMessageHandler
  {
    llarp::SendStatus queue_status{llarp::SendStatus::Success};
    bool queue_nowait_result{true};
    llarp::OutboundQueueStats stats{};

    std::vector<llarp::RouterID> queued_remotes;
    std::vector<llarp::PathID_t> removed_paths;
    size_t pump_count{0};
    size_t trigger_pump_count{0};

    llarp::runtime::Task<llarp::SendStatus>
    QueueMessage(const llarp::RouterID& remote, const llarp::LinkMessageView& msg) override;

    llarp::runtime::Task<bool>
    QueueMessageNoWait(const llarp::RouterID& remote, const llarp::LinkMessageView& msg) override;

    llarp::runtime::Task<bool>
    QueueMessagesNoWait(
        const llarp::RouterID& remote, std::span<const llarp::LinkMessageView> msgs) override;

    llarp::runtime::Task<void>
    Pump() override;

    void
    TriggerPump() override;

    llarp::runtime::Task<void>
    RemovePath(llarp::PathID_t pathid) override;

    llarp::OutboundQueueStats
    GetQueueStats() const override;
  };

  struct MockOutboundSessionMaker : public llarp::IOutboundSessionMaker
  {
    bool established_result{true};
    llarp::SessionResult create_result{llarp::SessionResult::Establish};
    bool should_connect_result{true};

    std::unordered_set<llarp::RouterID> pending_routers;
    std::vector<llarp::RouterID> created_routers;
    std::vector<llarp::RouterID> make_session_requests;
    std::vector<int> connect_random_requests;
    size_t established_count{0};
    size_t timeout_count{0};

    bool
    OnSessionEstablished(llarp::ILinkSession* session) override;

    void
    OnConnectTimeout(llarp::ILinkSession* session) override;

    llarp::runtime::Task<llarp::SessionResult>
    CreateSessionTo(llarp::RouterID router) override;

    llarp::runtime::Task<llarp::SessionResult>
    CreateSessionTo(llarp::RouterContact rc) override;

    void
    MakeSessionTo(llarp::RouterID router) override;

    llarp::runtime::Task<bool>
    HavePendingSessionTo(const llarp::RouterID& router) const override;

    llarp::runtime::Task<void>
    ConnectToRandomRouters(int numDesired) override;

    llarp::runtime::Task<bool>
    ShouldConnectTo(llarp::RouterID router) const override;
  };
}  // namespace mocks
