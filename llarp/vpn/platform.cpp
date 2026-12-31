#include <llarp/util/alloc.h>
#include <llarp/vpn/platform.hpp>
#include <cerrno>
#include <cstdint>
#include <mutex>
#include <stdexcept>
#include <system_error>
#include <queue>

#ifdef __linux__
#include <unistd.h>
#ifdef ANDROID
#include <llarp/vpn/android.hpp>
#else
#include <llarp/vpn/linux.hpp>
#endif
#endif
#ifdef __APPLE__
#include <llarp/vpn/apple.hpp>
#endif

#include <exception>

namespace llarp::vpn
{
  const llarp::net::Platform*
  IRouteManager::Net_ptr() const
  {
    return llarp::net::Platform::Default_ptr();
  }

  class DummyInterface : public NetworkInterface
  {
    std::mutex m_Mutex;
    std::queue<net::IPPacket> m_GottenPackets;
    std::array<int, 2> m_PipeFD{-1, -1};

   public:
    DummyInterface(InterfaceInfo info) : NetworkInterface{std::move(info)}
    {}

    ~DummyInterface() override
    {
      Stop();
    }

    void
    Start() override
    {
      if (::pipe(m_PipeFD.data()) != 0)
        throw std::system_error{errno, std::generic_category(), "DummyInterface::Start pipe"};
    }

    void
    Stop() override
    {
      if (m_PipeFD[1] >= 0)
      {
        ::close(m_PipeFD[1]);
        m_PipeFD[1] = -1;
      }
      if (m_PipeFD[0] >= 0)
      {
        ::close(m_PipeFD[0]);
        m_PipeFD[0] = -1;
      }
      I_Packet_IO::Stop();
    }

    int
    PollFD() const override
    {
      return m_PipeFD[0];
    }

    bool
    WritePacket(net::IPPacket _pkt) override
    {
      // drop invalid packets.
      if (not(_pkt.IsV4() or _pkt.IsV6()))
        return false;
      // don't handle anything except icmp.
      if (_pkt.IsV4() and _pkt.protocol() != static_cast<uint8_t>(net::IPProtocol::ICMP))
        return true;
      if (_pkt.IsV6() and _pkt.protocol() != static_cast<uint8_t>(net::IPProtocol::ICMP6))
        return true;

      // ensure ICMP header is long enough for type, code, and checksum without throwing
      const size_t ip_hdr_len = _pkt.IsV4()
          ? static_cast<size_t>(static_cast<unsigned>(_pkt.data()[0]) & 0x0fU) * 4U
          : sizeof(net::ipv6_header);
      if (ip_hdr_len < (_pkt.IsV4() ? sizeof(net::ip_header) : sizeof(net::ipv6_header))
          or ip_hdr_len > _pkt.size() or _pkt.size() - ip_hdr_len < 4)
        return false;

      // don't handle anything except ping requests.
      if (_pkt.IsV4() and _pkt.icmp_type() != 0x08)
        return true;
      if (_pkt.IsV6() and _pkt.icmp_type() != 128)
        return true;

      bool on_link{false};

      // check if we have the destination address on link
      for (const auto& addr : m_Info.addrs)
      {
        // for now we check if it's on the range.
        if (addr.range.Family() == _pkt.AF() and addr.range.Contains(_pkt.dstaddr()))
          on_link = true;
      }
      // dont reply to packets sent to offlink destinations.
      if (not on_link)
        return true;
      // reply to icmp ping.
      auto pkt = net::IPPacket::make_icmp_reply(_pkt);

      {
        std::scoped_lock lock{m_Mutex};
        m_GottenPackets.emplace(std::move(pkt));
      }
      byte_t x{};
      if (::write(m_PipeFD[1], &x, sizeof(x)) != sizeof(x))
      {
        std::scoped_lock lock{m_Mutex};
        if (not m_GottenPackets.empty())
          m_GottenPackets.pop();
        return false;
      }

      return true;
    }

    net::IPPacket
    ReadNextPacket() override
    {
      net::IPPacket pkt{};
      std::scoped_lock lock{m_Mutex};
      if (not m_GottenPackets.empty())
      {
        byte_t x{};
        if (::read(m_PipeFD[0], &x, sizeof(x)) == sizeof(x))
        {
          pkt = std::move(m_GottenPackets.front());
          m_GottenPackets.pop();
        }
      }
      return pkt;
    }
  };

  std::shared_ptr<NetworkInterface>
  Platform::CreateDummyInterface(InterfaceInfo info)
  {
    auto netif = std::make_shared<DummyInterface>(std::move(info));
    netif->Start();
    return std::static_pointer_cast<NetworkInterface>(netif);
  }

  std::shared_ptr<Platform>
  MakeNativePlatform(llarp::Context* ctx)
  {
    (void)ctx;
    std::shared_ptr<Platform> plat;
#ifdef __linux__
#ifdef ANDROID
    plat = std::make_shared<vpn::AndroidPlatform>(ctx);
#else
    plat = std::make_shared<vpn::LinuxPlatform>();
#endif
#endif
#ifdef __APPLE__
    plat = std::make_shared<vpn::ApplePlatform>();
#endif
    if (not plat)
      throw std::runtime_error{"no vpn platform supported on your platform"};
    return plat;
  }

  bool
  InterfaceAddress::operator<(const InterfaceAddress& other) const
  {
    return std::tie(range, fam) < std::tie(other.range, other.fam);
  }

  net::ipaddr_t
  InterfaceInfo::operator[](size_t idx) const
  {
    const auto& range = addrs[idx].range;
    if (range.IsV4())
      return net::TruncateV6(range.addr);
    return range.addr;
  }

  NetworkInterface::NetworkInterface(InterfaceInfo info) : m_Info{std::move(info)}
  {}

  const InterfaceInfo&
  NetworkInterface::Info() const
  {
    return m_Info;
  }

  void
  NetworkInterface::MaybeWakeUpperLayers() const
  {}

  const llarp::net::Platform&
  IRouteManager::Net() const
  {
    return *Net_ptr();
  }

  void
  IRouteManager::AddBlackhole()
  {}

  void
  IRouteManager::DelBlackhole()
  {}

  std::shared_ptr<NetworkInterface>
  Platform::CreateInterface(InterfaceInfo info, AbstractRouter* router)
  {
    if (auto netif = ObtainInterface(std::move(info), router))
    {
      netif->Start();
      return netif;
    }
    return nullptr;
  }

  std::shared_ptr<I_Packet_IO>
  Platform::create_packet_io(
      [[maybe_unused]] unsigned int ifindex,
      [[maybe_unused]] const std::optional<SockAddr>& dns_upstream_src)
  {
    throw std::runtime_error{"raw packet io is unimplemented"};
  }

}  // namespace llarp::vpn
