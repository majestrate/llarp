#pragma once

#include <llarp/crypto/types.hpp>
#include <llarp/routing/message_header.hpp>
#include <llarp/service/protocol.hpp>

namespace llarp::routing
{

  struct PathTransferMessage final : public MessageHeader
  {
    PathID_t P;
    service::ProtocolFrame T;
    TunnelNonce Y;

    PathTransferMessage() = default;
    PathTransferMessage(const service::ProtocolFrame& f, const PathID_t& p);
    PathTransferMessage(service::ProtocolFrame&& f, const PathID_t& p);
    PathTransferMessage(const PathTransferMessage&);
    PathTransferMessage(PathTransferMessage&&) noexcept;
    PathTransferMessage&
    operator=(const PathTransferMessage&);
    PathTransferMessage&
    operator=(PathTransferMessage&&) noexcept;

    runtime::Task<bool>
    HandleMessage(IMessageHandler*, AbstractRouter* r);

    void
    Clear();

    size_t
    overhead() const noexcept;

    size_t
    total_size() const noexcept;
  };

}  // namespace llarp::routing
