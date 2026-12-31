#include <llarp/handlers/null.hpp>

#include <llarp/ev/ev.hpp>
#include <llarp/net/ip_packet.hpp>
#include <llarp/router/abstractrouter.hpp>
#include <llarp/util/logging.hpp>
#include <llarp/vpn/egres_packet_router.hpp>

namespace llarp::handlers
{
  namespace
  {
    auto logcat = log::Cat("null-handler");
  }  // namespace

  NullEndpoint::NullEndpoint(AbstractRouter* r, llarp::service::Context* parent)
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

  NullEndpoint::~NullEndpoint()
  {
    if (m_Ticker)
      m_Ticker->stop();
  }

  bool
  NullEndpoint::Start()
  {
    if (not Endpoint::Start())
      return false;
    m_Ticker = Router()->loop()->make_ticker();
    Router()->loop()->spawn(RunTickerLoop());
    return true;
  }

  bool
  NullEndpoint::Stop()
  {
    if (m_Ticker)
      m_Ticker->stop();
    return Endpoint::Stop();
  }

  bool
  NullEndpoint::HandleInboundPacket(
      const service::ConvoTag tag, std::span<const byte_t> buf, service::ProtocolType t, uint64_t)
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
  NullEndpoint::GetIfName() const
  {
    return "";
  }

  std::shared_ptr<void>
  NullEndpoint::GetOwnerSelf()
  {
    return shared_from_this();
  }

  std::weak_ptr<void>
  NullEndpoint::GetOwnerWeak()
  {
    return weak_from_this();
  }

  bool
  NullEndpoint::SupportsV6() const
  {
    return false;
  }

  void
  NullEndpoint::SendPacketToRemote(std::span<const byte_t>, service::ProtocolType)
  {}

  net::ipv6addr_t
  NullEndpoint::ObtainIPForAddr(std::variant<service::Address, RouterID>)
  {
    return {0};
  }

  std::optional<std::variant<service::Address, RouterID>>
  NullEndpoint::ObtainAddrForIP(net::ipv6addr_t) const
  {
    return std::nullopt;
  }

  vpn::EgresPacketRouter*
  NullEndpoint::EgresPacketRouter()
  {
    return m_PacketRouter.get();
  }

  runtime::Task<void>
  NullEndpoint::RunTickerLoop()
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
}  // namespace llarp::handlers
