#include <mocks/mock_router_subsystems.hpp>

#include <llarp/router_contact.hpp>

namespace mocks
{
  llarp::runtime::Task<llarp::SendStatus>
  MockOutboundMessageHandler::QueueMessage(
      const llarp::RouterID& remote, const llarp::LinkMessageView&)
  {
    queued_remotes.push_back(remote);
    co_return queue_status;
  }

  llarp::runtime::Task<bool>
  MockOutboundMessageHandler::QueueMessageNoWait(
      const llarp::RouterID& remote, const llarp::LinkMessageView&)
  {
    queued_remotes.push_back(remote);
    co_return queue_nowait_result;
  }

  llarp::runtime::Task<bool>
  MockOutboundMessageHandler::QueueMessagesNoWait(
      const llarp::RouterID& remote, std::span<const llarp::LinkMessageView> msgs)
  {
    for (size_t i = 0; i < msgs.size(); ++i)
      queued_remotes.push_back(remote);
    co_return queue_nowait_result;
  }

  llarp::runtime::Task<void>
  MockOutboundMessageHandler::Pump()
  {
    ++pump_count;
    co_return;
  }

  void
  MockOutboundMessageHandler::TriggerPump()
  {
    ++trigger_pump_count;
  }

  llarp::runtime::Task<void>
  MockOutboundMessageHandler::RemovePath(llarp::PathID_t pathid)
  {
    removed_paths.push_back(pathid);
    co_return;
  }

  llarp::OutboundQueueStats
  MockOutboundMessageHandler::GetQueueStats() const
  {
    return stats;
  }

  bool
  MockOutboundSessionMaker::OnSessionEstablished(llarp::ILinkSession*)
  {
    ++established_count;
    return established_result;
  }

  void
  MockOutboundSessionMaker::OnConnectTimeout(llarp::ILinkSession*)
  {
    ++timeout_count;
  }

  llarp::runtime::Task<llarp::SessionResult>
  MockOutboundSessionMaker::CreateSessionTo(llarp::RouterID router)
  {
    created_routers.push_back(router);
    co_return create_result;
  }

  llarp::runtime::Task<llarp::SessionResult>
  MockOutboundSessionMaker::CreateSessionTo(llarp::RouterContact rc)
  {
    created_routers.push_back(rc.pubkey);
    co_return create_result;
  }

  void
  MockOutboundSessionMaker::MakeSessionTo(llarp::RouterID router)
  {
    make_session_requests.push_back(router);
    pending_routers.insert(router);
  }

  llarp::runtime::Task<bool>
  MockOutboundSessionMaker::HavePendingSessionTo(const llarp::RouterID& router) const
  {
    co_return pending_routers.contains(router);
  }

  llarp::runtime::Task<void>
  MockOutboundSessionMaker::ConnectToRandomRouters(int numDesired)
  {
    connect_random_requests.push_back(numDesired);
    co_return;
  }

  llarp::runtime::Task<bool>
  MockOutboundSessionMaker::ShouldConnectTo(llarp::RouterID) const
  {
    co_return should_connect_result;
  }
}  // namespace mocks
