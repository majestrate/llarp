#pragma once

#include <llarp/path/ihophandler.hpp>

#include <vector>

namespace mocks
{
  struct MockHopHandler : public llarp::path::IHopHandler
  {
    llarp::PathID_t rxid{};
    bool is_expired{false};
    bool is_expires_soon{false};
    bool send_result{true};
    bool upstream_result{true};
    bool downstream_result{true};
    bool lrsm_result{true};
    llarp_time_t last_activity{0s};

    size_t send_routing_count{0};
    byte_t last_tunnel_flags{0};
    std::vector<TrafficEvent_t> upstream_events;
    std::vector<TrafficEvent_t> downstream_events;
    std::vector<uint64_t> lrsm_statuses;

    mutable llarp::runtime::Actor m_Actor;

    explicit MockHopHandler(llarp::PathID_t id = {});

    llarp::PathID_t
    RXID() const override;

    bool
    Expired(llarp_time_t now) const override;

    bool
    ExpiresSoon(llarp_time_t now, llarp_time_t dlt) const override;

    llarp::runtime::Task<bool>
    SendRoutingMessage(llarp::routing::MessageView msg, llarp::AbstractRouter* r) override;

    llarp::runtime::Task<bool>
    SendRoutingMessageWithFlags(
        llarp::routing::MessageView msg, llarp::AbstractRouter* r, byte_t tunnel_flags) override;

    llarp::runtime::Task<bool>
    HandleUpstream(
        std::vector<byte_t> X,
        llarp::TunnelNonce Y,
        llarp::AbstractRouter* r,
        uint64_t version) override;

    llarp::runtime::Task<bool>
    HandleDownstream(
        std::vector<byte_t> X,
        llarp::TunnelNonce Y,
        llarp::AbstractRouter* r,
        uint64_t version) override;

    llarp_time_t
    LastRemoteActivityAt() const override;

    llarp::runtime::Task<bool>
    HandleLRSM(
        uint64_t status,
        std::array<llarp::EncryptedFrame, 8>& frames,
        llarp::AbstractRouter* r) override;

    llarp::runtime::Actor&
    owningActor() const noexcept override;

   protected:
    llarp::runtime::Task<void>
    HandleAllUpstream(
        std::vector<llarp::RelayUpstreamMessage> msgs, llarp::AbstractRouter* r) override;

    llarp::runtime::Task<void>
    HandleAllDownstream(
        std::vector<llarp::RelayDownstreamMessage> msgs, llarp::AbstractRouter* r) override;
  };
}  // namespace mocks
