#pragma once


#include <unordered_map>
#include <llarp/net/net.hpp>
#include <llarp/ev/libuv.hpp>
#include <llarp/encoding/variant.hpp>

#include <llarp/ev/udp_handle.hpp>
#include <llarp/ev/tcp_handle.hpp>

namespace mocks
{
  class Network;

  class MockUDPHandle : public llarp::UDPHandle
  {
    Network* const _net;
    std::optional<llarp::SockAddr> _addr;

   public:
    explicit MockUDPHandle(Network* net) : llarp::UDPHandle{}, _net{net}
    {}

    std::optional<llarp::SockAddr>
    LocalAddr() const override
    {
      return _addr;
    }

    bool
    listen(const llarp::SockAddr& addr) override;

    llarp::runtime::Task<bool>
    send(const llarp::SockAddr&, std::span<const byte_t>) override
    {
      co_return true;
    };

    llarp::runtime::Task<std::vector<llarp::UDPPacket>>
    recv() override
    {
      co_return std::vector<llarp::UDPPacket>{};
    }

    void
    close() override{};
  };
  class MockAcceptor : public llarp::TCPAcceptor
  {
   public:
    explicit MockAcceptor(llarp::TCPConnectionPool& pool) : llarp::TCPAcceptor{pool}
    {}

    ~MockAcceptor() override = default;

    bool
    Bind(llarp::SockAddr) override
    {
      return true;
    }

    llarp::runtime::Task<AcceptResult>
    Accept() override
    {
      co_return AcceptResult{nullptr, std::error_code{}};
    }

    std::optional<llarp::SockAddr>
    LocalAddr() const override
    {
      return std::nullopt;
    }

    void
    Close() override
    {}
  };

  class MockConnection : public llarp::TCPConnection
  {
   public:
    explicit MockConnection(llarp::TCPConnectionPool& pool) : TCPConnection{pool}
    {}
    ~MockConnection() override = default;

    llarp::runtime::Task<std::error_code>
    Send(std::span<const byte_t>) override
    {
      co_return std::error_code{};
    }

    llarp::runtime::AsyncGenerator<RecvResult>
    RecvAll() override
    {
      co_return;
    }

    llarp::runtime::Task<void>
    Close() override
    {
      co_return;
    }

    llarp::SockAddr
    LocalAddr() const override
    {
      return llarp::SockAddr{};
    }

    llarp::SockAddr
    RemoteAddr() const override
    {
      return llarp::SockAddr{};
    }

    int
    Bind(llarp::SockAddr) override
    {
      return 0;
    }

    bool
    Start() override
    {
      return true;
    }
  };

  class MockConnectionPool : public llarp::TCPConnectionPool
  {
   public:
    ~MockConnectionPool() override = default;
    llarp::runtime::Task<ConnectResult>
    Connect(llarp::SockAddr, std::optional<llarp::SockAddr> laddr = std::nullopt) override
    {
      (void)laddr;
      co_return ConnectResult{nullptr, std::error_code{}};
    }
    std::shared_ptr<llarp::TCPAcceptor>
    CreateAcceptor() override
    {
      auto ptr = std::make_shared<MockAcceptor>(*this);
      return std::static_pointer_cast<llarp::TCPAcceptor>(ptr);
    }
    std::shared_ptr<llarp::TCPConnection>
    MakeConnection(std::optional<llarp::SockAddr>) override
    {
      auto ptr = std::make_shared<MockConnection>(*this);
      return std::static_pointer_cast<llarp::TCPConnection>(ptr);
    }

    void
    CloseAll() override
    {}
  };

  class Network : public llarp::net::Platform, public llarp::EventLoop
  {
    std::unordered_multimap<std::string, llarp::IPRange> _network_interfaces;
    bool _snode;

    const Platform* const m_Default{Platform::Default_ptr()};
    llarp::EventLoop_ptr m_EventLoop;
    MockConnectionPool m_MockPool;

   public:
    Network(
        std::unordered_multimap<std::string, llarp::IPRange> network_interfaces, bool snode = true)
        : llarp::net::Platform{}
        , _network_interfaces{std::move(network_interfaces)}
        , _snode{snode}
        , m_EventLoop{llarp::EventLoop::create(1, 1024)}
    {}

    ~Network() override = default;

    const llarp::net::Platform*
    Net_ptr() const override
    {
      return this;
    }

    void
    run() override
    {
      m_EventLoop->run();
    };

    size_t
    num_worker_threads() const override
    {
      return m_EventLoop->num_worker_threads();
    }
    llarp::TCPConnectionPool&
      connection_pool() override
    {
      return m_MockPool;
    }

    llarp::runtime::Task<void>
    schedule_slow_work() override
    {
      return m_EventLoop->schedule_slow_work();
    }

    llarp::runtime::Task<void>
    schedule_work() override
    {
      return m_EventLoop->schedule_work();
    }

    void wakeup() override
    {
      m_EventLoop->wakeup();
    }

    bool
    inEventLoop() const override
    {
      return m_EventLoop->inEventLoop();
    }

    std::shared_ptr<llarp::EventLoopRepeater>
    make_repeater() override
    {
      return m_EventLoop->make_repeater();
    }

    std::shared_ptr<llarp::EventLoopWakeup>
    make_waker() override
    {
      return m_EventLoop->make_waker();
    }

    std::shared_ptr<llarp::EventLoopTicker>
    make_ticker() override
    {
      return m_EventLoop->make_ticker();
    }

    llarp::runtime::AsyncGenerator<llarp::net::IPPacket>
    add_network_interface(std::shared_ptr<llarp::vpn::NetworkInterface> netif) override
    {
      return m_EventLoop->add_network_interface(std::move(netif));
    }

    std::shared_ptr<llarp::EventLoopPoller>
    add_poller(int fd) override
    {
      return m_EventLoop->add_poller(fd);
    }

    llarp::runtime::Task<void>
    sleep(llarp_time_t delay_ms, llarp::runtime::Actor& resume_on) override
    {
      return m_EventLoop->sleep(delay_ms, resume_on);
    }

    llarp::runtime::Task<void>
    schedule_soon() override
    {
      return m_EventLoop->schedule_soon();
    }

    llarp_time_t
    time_now() const override
    {
      return m_EventLoop->time_now();
    }

    bool
    running() const override
    {
      return m_EventLoop->running();
    }

    void
    stop() override
    {
      m_EventLoop->stop();
    }

    llarp::RuntimeOptions
    Opts() const
    {
      return llarp::RuntimeOptions{false, false, _snode};
    }

    std::shared_ptr<llarp::UDPHandle>
    make_udp() override
    {
      return std::make_shared<MockUDPHandle>(this);
    }

    std::optional<std::string>
    GetBestNetIF(int af) const override
    {
      for (const auto& [k, range] : _network_interfaces)
        if (range.Family() == af and not IsBogonRange(range))
          return k;
      return std::nullopt;
    }

    std::optional<std::string>
    FindFreeTun() const override
    {
      return "mocktun0";
    }

    std::optional<llarp::SockAddr>
    GetInterfaceAddr(std::string_view ifname, int af) const override
    {
      for (const auto& [name, range] : _network_interfaces)
        if (range.Family() == af and name == ifname)
          return llarp::SockAddr{range.addr};
      return std::nullopt;
    }

    bool
    HasInterfaceAddress(llarp::net::ipaddr_t ip) const override
    {
      for (const auto& item : _network_interfaces)
        if (item.second.Contains(ip))
          return true;
      // check for wildcard
      return IsWildcardAddress(ip);
    }

    std::optional<llarp::SockAddr>
    AllInterfaces(llarp::SockAddr fallback) const override
    {
      return m_Default->AllInterfaces(fallback);
    }

    std::optional<int>
    GetInterfaceIndex(llarp::net::ipaddr_t ip) const override
    {
      return m_Default->GetInterfaceIndex(ip);
    }

    std::optional<llarp::IPRange>
    FindFreeRange() const override
    {
      auto ownsRange = [this](const auto& range) {
        for (const auto& [name, ownRange] : _network_interfaces)
        {
          if (ownRange * range)
            return true;
        }
        return false;
      };
      using namespace llarp;
      // generate possible ranges to in order of attempts
      std::list<IPRange> possibleRanges;
      for (byte_t oct = 16; oct < 32; ++oct)
      {
        possibleRanges.emplace_back(IPRange::FromIPv4(172, oct, 0, 1, 16));
      }
      for (byte_t oct = 0; oct < 255; ++oct)
      {
        possibleRanges.emplace_back(IPRange::FromIPv4(10, oct, 0, 1, 16));
      }
      for (byte_t oct = 0; oct < 255; ++oct)
      {
        possibleRanges.emplace_back(IPRange::FromIPv4(192, 168, oct, 1, 24));
      }
      // for each possible range pick the first one we don't own
      for (const auto& range : possibleRanges)
      {
        if (not ownsRange(range))
          return range;
      }
      return std::nullopt;
    }

    std::string
    LoopbackInterfaceName() const override
    {
      for (const auto& [name, range] : _network_interfaces)
        if (IsLoopbackAddress(range.addr))
          return name;
      throw std::runtime_error{"no loopback interface?"};
    }

      std::vector<llarp::net::InterfaceInfo>
      AllNetworkInterfaces() const override
      {
          std::map<std::string, llarp::net::InterfaceInfo> _addrs;
          for(const auto & [ifname, range] : _network_interfaces)
          {
             auto & ent = _addrs[ifname];
             ent.name = ifname;
             ent.addrs.emplace_back(range);
          }
          std::vector<llarp::net::InterfaceInfo> infos;
          for(const auto & [name, info] : _addrs)
          {
              infos.emplace_back(info);
              infos.back().index = infos.size();
          }
          return infos;
      }
  };

  bool
  MockUDPHandle::listen(const llarp::SockAddr& addr)
  {
    if (not _net->HasInterfaceAddress(addr.getIP()))
      return false;
    _addr = addr;
    return true;
  }

}  // namespace mocks
