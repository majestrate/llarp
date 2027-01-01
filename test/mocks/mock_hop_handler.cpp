#include <mocks/mock_hop_handler.hpp>

namespace mocks
{
  MockHopHandler::MockHopHandler(llarp::PathID_t id) : rxid{id}
  {}

  llarp::PathID_t
  MockHopHandler::RXID() const
  {
    return rxid;
  }

  bool
  MockHopHandler::Expired(llarp_time_t) const
  {
    return is_expired;
  }

  bool
  MockHopHandler::ExpiresSoon(llarp_time_t, llarp_time_t) const
  {
    return is_expires_soon;
  }

  llarp::runtime::Task<bool>
  MockHopHandler::SendRoutingMessage(llarp::routing::MessageView, llarp::AbstractRouter*)
  {
    ++send_routing_count;
    last_tunnel_flags = 0;
    co_return send_result;
  }

  llarp::runtime::Task<bool>
  MockHopHandler::SendRoutingMessageWithFlags(
      llarp::routing::MessageView, llarp::AbstractRouter*, byte_t tunnel_flags)
  {
    ++send_routing_count;
    last_tunnel_flags = tunnel_flags;
    co_return send_result;
  }

  llarp::runtime::Task<bool>
  MockHopHandler::HandleUpstream(
      std::vector<byte_t> X, llarp::TunnelNonce Y, llarp::AbstractRouter*, uint64_t version)
  {
    upstream_events.push_back(TrafficEvent_t{.payload = std::move(X), .nonce = Y, .version = version});
    co_return upstream_result;
  }

  llarp::runtime::Task<bool>
  MockHopHandler::HandleDownstream(
      std::vector<byte_t> X, llarp::TunnelNonce Y, llarp::AbstractRouter*, uint64_t version)
  {
    downstream_events.push_back(
        TrafficEvent_t{.payload = std::move(X), .nonce = Y, .version = version});
    co_return downstream_result;
  }

  llarp_time_t
  MockHopHandler::LastRemoteActivityAt() const
  {
    return last_activity;
  }

  llarp::runtime::Task<bool>
  MockHopHandler::HandleLRSM(
      uint64_t status, std::array<llarp::EncryptedFrame, 8>&, llarp::AbstractRouter*)
  {
    lrsm_statuses.push_back(status);
    co_return lrsm_result;
  }

  llarp::runtime::Actor&
  MockHopHandler::owningActor() const noexcept
  {
    return m_Actor;
  }

  llarp::runtime::Task<void>
  MockHopHandler::HandleAllUpstream(std::vector<llarp::RelayUpstreamMessage>, llarp::AbstractRouter*)
  {
    co_return;
  }

  llarp::runtime::Task<void>
  MockHopHandler::HandleAllDownstream(
      std::vector<llarp::RelayDownstreamMessage>, llarp::AbstractRouter*)
  {
    co_return;
  }
}  // namespace mocks
