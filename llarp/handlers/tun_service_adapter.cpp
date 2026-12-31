#include <llarp/handlers/tun_service_adapter.hpp>

#include <llarp/handlers/tun.hpp>
#include <llarp/service/endpoint.hpp>

#include <utility>

namespace llarp::handlers
{
  namespace
  {
    struct TunServiceEndpoint final : public service::Endpoint
    {
      std::weak_ptr<TunEndpoint> m_Tun;

      TunServiceEndpoint(
          AbstractRouter* r, service::Context* parent, std::weak_ptr<TunEndpoint> tun)
          : service::Endpoint{r, parent}, m_Tun{std::move(tun)}
      {}

      std::shared_ptr<void>
      GetOwnerSelf() override
      {
        return m_Tun.lock();
      }

      std::weak_ptr<void>
      GetOwnerWeak() override
      {
        return m_Tun;
      }

      bool
      Configure(const NetworkConfig& conf, const DnsConfig& dnsConf) override
      {
        if (auto tun = m_Tun.lock())
          return tun->Configure(conf, dnsConf);
        return false;
      }

      bool
      Start() override
      {
        if (auto tun = m_Tun.lock())
          return tun->Start();
        return false;
      }

      bool
      Stop() override
      {
        if (auto tun = m_Tun.lock())
          return tun->Stop();
        return service::Endpoint::Stop();
      }

      runtime::Task<void>
      Tick(llarp_time_t now) override
      {
        if (auto tun = m_Tun.lock())
          co_await tun->Tick(now);
      }

      runtime::Task<void>
      Pump(llarp_time_t now) override
      {
        if (auto tun = m_Tun.lock())
          co_await tun->Pump(now);
      }

      void
      ResetInternalState() override
      {
        if (auto tun = m_Tun.lock())
          tun->ResetInternalState();
      }

      void
      Thaw() override
      {
        if (auto tun = m_Tun.lock())
          tun->Thaw();
      }

      std::string
      GetIfName() const override
      {
        if (auto tun = m_Tun.lock())
          return tun->GetIfName();
        return {};
      }

      std::unordered_map<std::string, std::string>
      NotifyParams() const override
      {
        if (auto tun = m_Tun.lock())
          return tun->NotifyParams();
        return service::Endpoint::NotifyParams();
      }

      std::shared_ptr<dns::Server>
      DNS() const override
      {
        if (auto tun = m_Tun.lock())
          return tun->DNS();
        return nullptr;
      }

      vpn::NetworkInterface*
      GetVPNInterface() override
      {
        if (auto tun = m_Tun.lock())
          return tun->GetVPNInterface();
        return nullptr;
      }

      bool
      SetupNetworking() override
      {
        if (auto tun = m_Tun.lock())
          return tun->SetupNetworking();
        return false;
      }

      void
      SendPacketToRemote(std::span<const byte_t> pkt, service::ProtocolType t) override
      {
        if (auto tun = m_Tun.lock())
          tun->SendPacketToRemote(pkt, t);
      }

      bool
      HandleInboundPacket(
          const service::ConvoTag tag,
          std::span<const byte_t> pkt,
          service::ProtocolType t,
          uint64_t seqno) override
      {
        if (auto tun = m_Tun.lock())
          return tun->HandleInboundPacket(tag, pkt, t, seqno);
        return false;
      }

      bool
      HandleInboundPacket(
          const service::ConvoTag tag,
          std::vector<byte_t>&& pkt,
          service::ProtocolType t,
          uint64_t seqno) override
      {
        if (auto tun = m_Tun.lock())
          return tun->HandleInboundPacket(tag, std::move(pkt), t, seqno);
        return false;
      }

      bool
      HasIfAddr() const override
      {
        if (auto tun = m_Tun.lock())
          return tun->HasIfAddr();
        return false;
      }

      net::ipv6addr_t
      GetIfAddr() const override
      {
        if (auto tun = m_Tun.lock())
          return tun->GetIfAddr();
        return {};
      }

      bool
      SupportsV6() const override
      {
        if (auto tun = m_Tun.lock())
          return tun->SupportsV6();
        return false;
      }

      std::optional<net::TrafficPolicy>
      GetExitPolicy() const override
      {
        if (auto tun = m_Tun.lock())
          return tun->GetExitPolicy();
        return std::nullopt;
      }

      std::set<IPRange>
      GetOwnedRanges() const override
      {
        if (auto tun = m_Tun.lock())
          return tun->GetOwnedRanges();
        return {};
      }

      llarp_time_t
      PathAlignmentTimeout() const override
      {
        if (auto tun = m_Tun.lock())
          return tun->PathAlignmentTimeout();
        return service::Endpoint::PathAlignmentTimeout();
      }

      net::ipv6addr_t
      ObtainIPForAddr(std::variant<service::Address, RouterID> addr) override
      {
        if (auto tun = m_Tun.lock())
          return tun->ObtainIPForAddr(std::move(addr));
        return {};
      }

      std::optional<std::variant<service::Address, RouterID>>
      ObtainAddrForIP(net::ipv6addr_t ip) const override
      {
        if (auto tun = m_Tun.lock())
          return tun->ObtainAddrForIP(ip);
        return std::nullopt;
      }

      bool
      SendToOrQueue(
          service::ConvoTag tag, std::span<const byte_t> payload, service::ProtocolType t) override
      {
        if (auto tun = m_Tun.lock())
          return tun->SendToOrQueue(tag, payload, t);
        return false;
      }

      bool
      SendToOrQueue(
          service::ConvoTag tag, std::vector<byte_t>& payload, service::ProtocolType t) override
      {
        if (auto tun = m_Tun.lock())
          return tun->SendToOrQueue(tag, payload, t);
        return false;
      }
    };
  }  // namespace

  std::shared_ptr<service::Endpoint>
  MakeTunServiceEndpoint(
      AbstractRouter* router, service::Context* parent, std::weak_ptr<TunEndpoint> tun)
  {
    return std::make_shared<TunServiceEndpoint>(router, parent, std::move(tun));
  }

}  // namespace llarp::handlers
