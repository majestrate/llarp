#include <mocks/mock_routing_handler.hpp>

#include <llarp/exit/exit_messages.hpp>
#include <llarp/messages/discard.hpp>
#include <llarp/routing/path_confirm_message.hpp>
#include <llarp/routing/path_latency_message.hpp>
#include <llarp/routing/path_transfer_message.hpp>
#include <llarp/routing/transfer_traffic_message.hpp>
#include <llarp/service/protocol.hpp>

namespace mocks
{
  llarp::runtime::Task<bool>
  MockRoutingHandler::HandleObtainExitMessage(
      const llarp::routing::ObtainExitMessage& msg, llarp::AbstractRouter*)
  {
    ++obtain_exit_count;
    last_from = msg.from;
    last_flags = msg.tunnel_flags;
    last_seq = msg.S;
    co_return return_value;
  }

  llarp::runtime::Task<bool>
  MockRoutingHandler::HandleGrantExitMessage(
      const llarp::routing::GrantExitMessage& msg, llarp::AbstractRouter*)
  {
    ++grant_exit_count;
    last_from = msg.from;
    last_flags = msg.tunnel_flags;
    last_seq = msg.S;
    co_return return_value;
  }

  llarp::runtime::Task<bool>
  MockRoutingHandler::HandleRejectExitMessage(
      const llarp::routing::RejectExitMessage& msg, llarp::AbstractRouter*)
  {
    ++reject_exit_count;
    last_from = msg.from;
    last_flags = msg.tunnel_flags;
    last_seq = msg.S;
    co_return return_value;
  }

  llarp::runtime::Task<bool>
  MockRoutingHandler::HandleTransferTrafficMessage(
      llarp::routing::TransferTrafficMessage& msg, llarp::AbstractRouter*)
  {
    ++transfer_traffic_count;
    last_from = msg.from;
    last_flags = msg.tunnel_flags;
    last_seq = msg.S;
    co_return return_value;
  }

  llarp::runtime::Task<bool>
  MockRoutingHandler::HandleUpdateExitMessage(
      const llarp::routing::UpdateExitMessage& msg, llarp::AbstractRouter*)
  {
    ++update_exit_count;
    last_from = msg.from;
    last_flags = msg.tunnel_flags;
    last_seq = msg.S;
    co_return return_value;
  }

  llarp::runtime::Task<bool>
  MockRoutingHandler::HandleUpdateExitVerifyMessage(
      const llarp::routing::UpdateExitVerifyMessage& msg, llarp::AbstractRouter*)
  {
    ++update_exit_verify_count;
    last_from = msg.from;
    last_flags = msg.tunnel_flags;
    last_seq = msg.S;
    co_return return_value;
  }

  llarp::runtime::Task<bool>
  MockRoutingHandler::HandleCloseExitMessage(
      const llarp::routing::CloseExitMessage& msg, llarp::AbstractRouter*)
  {
    ++close_exit_count;
    last_from = msg.from;
    last_flags = msg.tunnel_flags;
    last_seq = msg.S;
    co_return return_value;
  }

  llarp::runtime::Task<bool>
  MockRoutingHandler::HandleDataDiscardMessage(
      const llarp::routing::DataDiscardMessage& msg, llarp::AbstractRouter*)
  {
    ++data_discard_count;
    last_from = msg.from;
    last_flags = msg.tunnel_flags;
    last_seq = msg.S;
    co_return return_value;
  }

  llarp::runtime::Task<bool>
  MockRoutingHandler::HandlePathTransferMessage(
      const llarp::routing::PathTransferMessage& msg, llarp::AbstractRouter*)
  {
    ++path_transfer_count;
    last_from = msg.from;
    last_flags = msg.tunnel_flags;
    last_seq = msg.S;
    co_return return_value;
  }

  llarp::runtime::Task<bool>
  MockRoutingHandler::HandleHiddenServiceFrame(llarp::service::ProtocolFrame&& msg)
  {
    ++hidden_service_frame_count;
    last_from = msg.from;
    last_flags = msg.tunnel_flags;
    last_seq = msg.S;
    co_return return_value;
  }

  llarp::runtime::Task<bool>
  MockRoutingHandler::HandlePathConfirmMessage(
      const llarp::routing::PathConfirmMessage& msg, llarp::AbstractRouter*)
  {
    ++path_confirm_count;
    last_from = msg.from;
    last_flags = msg.tunnel_flags;
    last_seq = msg.S;
    co_return return_value;
  }

  llarp::runtime::Task<bool>
  MockRoutingHandler::HandlePathLatencyMessage(
      const llarp::routing::PathLatencyMessage& msg, llarp::AbstractRouter*)
  {
    ++path_latency_count;
    last_from = msg.from;
    last_flags = msg.tunnel_flags;
    last_seq = msg.S;
    co_return return_value;
  }

  llarp::runtime::Task<bool>
  MockRoutingHandler::HandleDHTMessage(const llarp::dht::Message&, llarp::AbstractRouter*)
  {
    ++dht_message_count;
    co_return return_value;
  }
}  // namespace mocks
