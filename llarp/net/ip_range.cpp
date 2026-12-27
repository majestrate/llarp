#include <llarp/util/alloc.h>
#include <llarp/net/ip_range.hpp>

#include <llarp/encoding/bt_serialize.hpp>
#include <charconv>

namespace llarp
{
  IPRange::IPRange(std::string _range)
  {
    if (not FromString(_range))
      throw std::invalid_argument{
          fmt::format("IP string '{}' cannot be parsed as IP range", _range)};
  }

  IPRange
  IPRange::V4MappedRange()
  {
    return IPRange{Addr_t::from_host(0x0000'ffff'0000'0000UL), net::netmask_ipv6_bits(96)};
  }

  IPRange
  IPRange::FromIPv4(byte_t a, byte_t b, byte_t c, byte_t d, byte_t mask)
  {
    return IPRange{
        net::ExpandV4(net::ipaddr_ipv4_bits(a, b, c, d)), net::netmask_ipv6_bits(mask + 96)};
  }

  IPRange
  IPRange::FromIPv4(net::ipv4addr_t addr, net::ipv4addr_t netmask)
  {
    return IPRange{net::ExpandV4(addr), net::netmask_ipv6_bits(bits::count_bits(netmask) + 96)};
  }

  bool
  IPRange::IsV4() const
  {
    return V4MappedRange().Contains(addr);
  }

  int
  IPRange::Family() const
  {
    if (IsV4())
      return AF_INET;
    return AF_INET6;
  }

  int
  IPRange::HostmaskBits() const
  {
    if (IsV4())
    {
      return bits::count_bits(net::TruncateV6(netmask_bits));
    }
    return bits::count_bits(netmask_bits);
  }

  bool
  IPRange::operator*(const IPRange& other) const
  {
    return Contains(other) or other.Contains(*this);
  }

  bool
  IPRange::Contains(const IPRange& other) const
  {
    return Contains(other.addr) and Contains(other.HighestAddr());
  }

  bool
  IPRange::Contains(const net::ipv4addr_t& ip) const
  {
    if (not IsV4())
      return false;
    return Contains(net::ExpandV4(ip));
  }

  net::ipaddr_t
  IPRange::BaseAddr() const
  {
    if (IsV4())
    {
      return net::ToNet(net::ToHost(net::TruncateV6(addr)) + huint32_t{1});
    }
    return net::ToNet(net::ToHost(addr) + huint128_t{1});
  }

  bool
  IPRange::Contains(const net::ipaddr_t& ip) const
  {
    return var::visit([this](auto&& addr_v) { return Contains(addr_v); }, ip);
  }

  IPRange::Addr_t
  IPRange::HighestAddr() const
  {
    return net::ToNet(
        net::ToHost(addr & netmask_bits)
        + (huint128_t{1} << (128 - bits::count_bits_128(netmask_bits.n))) - huint128_t{1});
  }

  bool
  IPRange::operator<(const IPRange& other) const
  {
    const auto maskedA = net::ToHost(addr & netmask_bits),
               maskedB = net::ToHost(other.addr & other.netmask_bits);
    const auto h_net_bits = net::ToHost(netmask_bits);
    const auto h_other_bits = net::ToHost(other.netmask_bits);
    return std::tie(maskedA, h_net_bits) < std::tie(maskedB, h_other_bits);
  }

  bool
  IPRange::operator==(const IPRange& other) const
  {
    return addr == other.addr and netmask_bits == other.netmask_bits;
  }

  std::string
  IPRange::ToString() const
  {
    return BaseAddressString() + "/" + std::to_string(HostmaskBits());
  }

  bool
  IPRange::FromString(std::string str)
  {
    const auto colinpos = str.find(":");
    const auto slashpos = str.find("/");
    std::string bitsstr;
    if (slashpos != std::string::npos)
    {
      bitsstr = str.substr(slashpos + 1);
      str = str.substr(0, slashpos);
    }
    if (colinpos == std::string::npos)
    {
      net::ipv4addr_t ip;
      if (!ip.FromString(str))
        return false;
      addr = net::ExpandV4(ip);
      if (!bitsstr.empty())
      {
        int bits = 0;
        const auto* begin = bitsstr.data();
        const auto* end = begin + bitsstr.size();
        const auto [ptr, ec] = std::from_chars(begin, end, bits);
        if (ec != std::errc{} || ptr != end || bits < 0 || bits > 32)
          return false;
        netmask_bits = net::netmask_ipv6_bits(96 + bits);
      }
      else
        netmask_bits = net::netmask_ipv6_bits(128);
    }
    else
    {
      if (!addr.FromString(str))
        return false;
      if (!bitsstr.empty())
      {
        int bits = 0;
        const auto* begin = bitsstr.data();
        const auto* end = begin + bitsstr.size();
        const auto [ptr, ec] = std::from_chars(begin, end, bits);
        if (ec != std::errc{} || ptr != end || bits < 0 || bits > 128)
          return false;
        netmask_bits = net::netmask_ipv6_bits(bits);
      }
      else
      {
        netmask_bits = net::netmask_ipv6_bits(128);
      }
    }
    return true;
  }

  std::string
  IPRange::BaseAddressString() const
  {
    if (IsV4())
    {
      const auto addr4 = net::TruncateV6(addr);
      return addr4.ToString();
    }
    return addr.ToString();
  }

  std::string
  IPRange::NetmaskString() const
  {
    if (IsV4())
    {
      const auto mask = net::TruncateV6(netmask_bits);
      return mask.ToString();
    }
    return netmask_bits.ToString();
  }

  std::optional<IPRange>
  IPRange::FindPrivateRange(const std::set<IPRange>& excluding)
  {
    auto good = [&excluding](const IPRange& range) -> bool {
      for (const auto& ex : excluding)
        if (ex * range)
          return false;
      return true;
    };
    for (int oct = 16; oct <= 31; ++oct)
      if (auto range = IPRange::FromIPv4(172, oct, 0, 1, 16); good(range))
        return range;
    for (int oct = 0; oct <= 255; ++oct)
      if (auto range = IPRange::FromIPv4(10, oct, 0, 1, 16); good(range))
        return range;
    for (int oct = 0; oct <= 255; ++oct)
      if (auto range = IPRange::FromIPv4(192, 168, oct, 1, 24); good(range))
        return range;
    return std::nullopt;
  }

}  // namespace llarp
