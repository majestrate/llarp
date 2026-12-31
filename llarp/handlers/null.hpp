#pragma once

#include <llarp/service/endpoint.hpp>
#include <llarp/service/protocol_type.hpp>
#include <llarp/util/buffer.hpp>

#include <cstdint>
#include <memory>
#include <optional>
#include <span>
#include <string>
#include <variant>

namespace llarp
{
  struct AbstractRouter;
  class EventLoopTicker;
}  // namespace llarp

namespace llarp::vpn
{
  class EgresPacketRouter;
}  // namespace llarp::vpn

namespace llarp::handlers
{
  struct NullEndpoint final : public llarp::service::Endpoint,
                              public std::enable_shared_from_this<NullEndpoint>
  {
    NullEndpoint(AbstractRouter* r, llarp::service::Context* parent);

    ~NullEndpoint() override;

    bool
    Start() override;

    bool
    Stop() override;

    bool
    HandleInboundPacket(
        const service::ConvoTag tag,
        std::span<const byte_t> buf,
        service::ProtocolType t,
        uint64_t) override;

    std::string
    GetIfName() const override;

    std::shared_ptr<void>
    GetOwnerSelf() override;

    std::weak_ptr<void>
    GetOwnerWeak() override;

    bool
    SupportsV6() const override;

    void SendPacketToRemote(std::span<const byte_t>, service::ProtocolType) override;

    net::ipv6addr_t ObtainIPForAddr(std::variant<service::Address, RouterID>) override;

    std::optional<std::variant<service::Address, RouterID>> ObtainAddrForIP(
        net::ipv6addr_t) const override;

    vpn::EgresPacketRouter*
    EgresPacketRouter() override;

   private:
    runtime::Task<void>
    RunTickerLoop();

    std::shared_ptr<EventLoopTicker> m_Ticker;
    std::unique_ptr<vpn::EgresPacketRouter> m_PacketRouter;
  };
}  // namespace llarp::handlers
