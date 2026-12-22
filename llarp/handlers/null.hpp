#pragma once

#include <cstdint>
#include <llarp/service/endpoint.hpp>
#include <llarp/service/protocol_type.hpp>
#include <llarp/router/abstractrouter.hpp>
#include <llarp/ev/ev.hpp>
#include <llarp/vpn/egres_packet_router.hpp>
#include <llarp/net/ip_packet.hpp>
#include <llarp/util/buffer.hpp>

namespace llarp::handlers
{
  struct NullEndpoint final : public llarp::service::Endpoint,
                              public std::enable_shared_from_this<NullEndpoint>
  {
    inline static auto logcat = log::Cat("null-handler");

    NullEndpoint(AbstractRouter* r, llarp::service::Context* parent)
        : llarp::service::Endpoint{r, parent}
        , m_PacketRouter{new vpn::EgresPacketRouter{[](auto from, auto pkt) {
          var::visit(
              [&pkt](auto&& from) {
                log::error(
                    logcat, "unhandled traffic from: {} of {} bytes", from.ToString(), pkt.size());
              },
              from);
        }}}
    {}

    ~NullEndpoint() override
    {
      if (m_Ticker)
        m_Ticker->stop();
    }

    bool
    Start() override
    {
      if (not Endpoint::Start())
        return false;
      m_Ticker = Router()->loop()->make_ticker();
      Router()->loop()->spawn(RunTickerLoop());
      return true;
    }

    bool
    Stop() override
    {
      if (m_Ticker)
        m_Ticker->stop();
      return Endpoint::Stop();
    }

    bool
    HandleInboundPacket(
        const service::ConvoTag tag,
        std::span<const byte_t> buf,
        service::ProtocolType t,
        uint64_t) override
    {
      log::trace(logcat, "Inbound {} packet ({}B) on convo {}", t, buf.size(), tag);
      if (t == service::ProtocolType::Control)
      {
        return true;
      }
      if (t == service::ProtocolType::TrafficV4 or t == service::ProtocolType::TrafficV6)
      {
        if (auto from = GetEndpointWithConvoTag(tag))
        {
          net::IPPacket pkt{};
          if (not pkt.Load(buf))
          {
            log::warning(logcat, "invalid ip packet from remote T={}", tag);
            return false;
          }
          m_PacketRouter->HandleIPPacketFrom(std::move(*from), std::move(pkt));
          return true;
        }
        else
        {
          log::warning(logcat, "did not handle packet, no endpoint with convotag T={}", tag);
          return false;
        }
      }
      if (t == service::ProtocolType::QUIC)
        return false;
      return true;
    }

    std::string
    GetIfName() const override
    {
      return "";
    }

    path::PathSet_ptr
    GetSelf() override
    {
      return shared_from_this();
    }

    std::weak_ptr<path::PathSet>
    GetWeak() override
    {
      return weak_from_this();
    }

    bool
    SupportsV6() const override
    {
      return false;
    }

    void SendPacketToRemote(std::span<const byte_t>, service::ProtocolType) override{};

    net::ipv6addr_t
    ObtainIPForAddr(std::variant<service::Address, RouterID>) override
    {
      return {0};
    }

    std::optional<std::variant<service::Address, RouterID>>
    ObtainAddrForIP(net::ipv6addr_t) const override
    {
      return std::nullopt;
    }

    vpn::EgresPacketRouter*
    EgresPacketRouter() override
    {
      return m_PacketRouter.get();
    }

   private:
    runtime::Task<void>
    RunTickerLoop()
    {
      auto weak = weak_from_this();
      auto ticker = m_Ticker;
      auto loop = Router()->loop();
      while (ticker && co_await ticker->Wait())
      {
        auto keepalive = weak.lock();
        if (not keepalive)
          co_return;
        co_await Pump(Now());
        if (not loop->running())
          co_return;
        co_await loop->schedule();
      }
    }

    std::shared_ptr<EventLoopTicker> m_Ticker;
    std::unique_ptr<vpn::EgresPacketRouter> m_PacketRouter;
  };
}  // namespace llarp::handlers
