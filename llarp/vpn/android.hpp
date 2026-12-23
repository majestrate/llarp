#pragma once

#include <stdio.h>
#include <unistd.h>

#include <llarp/util/non_blocking.hpp>
#include <llarp/net/ip_packet.hpp>
#include <llarp/vpn/platform.hpp>
#include <llarp/vpn/common.hpp>
#include <llarp.hpp>

namespace llarp::vpn
{
  class AndroidInterface : public NetworkInterface
  {
    const util::FD m_FD;

   public:
    AndroidInterface(InterfaceInfo info, int fd) : NetworkInterface{std::move(info)}, m_FD{fd}
    {
      if (m_FD.fd() == -1)
        throw std::runtime_error(
            "Error opening AndroidVPN layer FD: " + std::string{strerror(errno)});
      util::NonBlocking{m_FD};
    }

    ~AndroidInterface() override = default;

    int
    PollFD() const override
    {
      return m_FD.fd();
    }

    net::IPPacket
    ReadNextPacket() override
    {
      std::vector<byte_t> pkt;
      pkt.resize(net::IPPacket::MaxSize);
      const auto n = ::read(m_FD.fd(), pkt.data(), pkt.size());
      if (n <= 0)
        return net::IPPacket{};
      pkt.resize(std::min(static_cast<size_t>(n), pkt.size()));
      return net::IPPacket{std::move(pkt)};
    }

    bool
    WritePacket(net::IPPacket pkt) override
    {
      const auto sz = ::write(m_FD.fd(), pkt.data(), pkt.size());
      if (sz <= 0)
        return false;
      return sz == static_cast<ssize_t>(pkt.size());
    }
  };

  class AndroidRouteManager : public IRouteManager
  {
    void AddRoute(net::ipaddr_t, net::ipaddr_t) override{};

    void DelRoute(net::ipaddr_t, net::ipaddr_t) override{};

    void
    AddDefaultRouteViaInterface(NetworkInterface&) override {};

    void
    DelDefaultRouteViaInterface(NetworkInterface&) override {};

    void
    AddRouteViaInterface(NetworkInterface&, IPRange) override {};

    void
    DelRouteViaInterface(NetworkInterface&, IPRange) override {};

    std::vector<net::ipaddr_t>
    GetGatewaysNotOnInterface(NetworkInterface&) override
    {
      return std::vector<net::ipaddr_t>{};
    };
  };

  class AndroidPlatform : public Platform
  {
    AndroidRouteManager _routeManager{};
    const int fd;

   public:
    AndroidPlatform(llarp::Context* ctx) : fd{ctx->androidFD}
    {}

    std::shared_ptr<NetworkInterface>
    ObtainInterface(InterfaceInfo info, AbstractRouter*) override
    {
      return std::static_pointer_cast<NetworkInterface>(
          std::make_shared<AndroidInterface>(std::move(info), fd));
    }
    IRouteManager&
    RouteManager() override
    {
      return _routeManager;
    }
  };

}  // namespace llarp::vpn
