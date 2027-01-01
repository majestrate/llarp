#pragma once

#include <llarp/path/path_types.hpp>
#include <llarp/routing/handler.hpp>

#include <cstddef>
#include <cstdint>

namespace mocks
{
  struct MockRoutingHandler : public llarp::routing::IMessageHandler
  {
    bool return_value{true};

    size_t obtain_exit_count{0};
    size_t grant_exit_count{0};
    size_t reject_exit_count{0};
    size_t transfer_traffic_count{0};
    size_t update_exit_count{0};
    size_t update_exit_verify_count{0};
    size_t close_exit_count{0};
    size_t data_discard_count{0};
    size_t path_transfer_count{0};
    size_t hidden_service_frame_count{0};
    size_t path_confirm_count{0};
    size_t path_latency_count{0};
    size_t dht_message_count{0};

    llarp::PathID_t last_from{};
    byte_t last_flags{0};
    uint64_t last_seq{0};

    llarp::runtime::Task<bool>
    HandleObtainExitMessage(
        const llarp::routing::ObtainExitMessage& msg, llarp::AbstractRouter* r) override;

    llarp::runtime::Task<bool>
    HandleGrantExitMessage(
        const llarp::routing::GrantExitMessage& msg, llarp::AbstractRouter* r) override;

    llarp::runtime::Task<bool>
    HandleRejectExitMessage(
        const llarp::routing::RejectExitMessage& msg, llarp::AbstractRouter* r) override;

    llarp::runtime::Task<bool>
    HandleTransferTrafficMessage(
        llarp::routing::TransferTrafficMessage& msg, llarp::AbstractRouter* r) override;

    llarp::runtime::Task<bool>
    HandleUpdateExitMessage(
        const llarp::routing::UpdateExitMessage& msg, llarp::AbstractRouter* r) override;

    llarp::runtime::Task<bool>
    HandleUpdateExitVerifyMessage(
        const llarp::routing::UpdateExitVerifyMessage& msg, llarp::AbstractRouter* r) override;

    llarp::runtime::Task<bool>
    HandleCloseExitMessage(
        const llarp::routing::CloseExitMessage& msg, llarp::AbstractRouter* r) override;

    llarp::runtime::Task<bool>
    HandleDataDiscardMessage(
        const llarp::routing::DataDiscardMessage& msg, llarp::AbstractRouter* r) override;

    llarp::runtime::Task<bool>
    HandlePathTransferMessage(
        const llarp::routing::PathTransferMessage& msg, llarp::AbstractRouter* r) override;

    llarp::runtime::Task<bool>
    HandleHiddenServiceFrame(llarp::service::ProtocolFrame&& msg) override;

    llarp::runtime::Task<bool>
    HandlePathConfirmMessage(
        const llarp::routing::PathConfirmMessage& msg, llarp::AbstractRouter* r) override;

    llarp::runtime::Task<bool>
    HandlePathLatencyMessage(
        const llarp::routing::PathLatencyMessage& msg, llarp::AbstractRouter* r) override;

    llarp::runtime::Task<bool>
    HandleDHTMessage(const llarp::dht::Message& msg, llarp::AbstractRouter* r) override;
  };
}  // namespace mocks
