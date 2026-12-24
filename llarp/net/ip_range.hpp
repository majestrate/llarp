#pragma once

#include <llarp/net/ip.hpp>
#include <llarp/net/net_int.hpp>
#include <llarp/net/net_bits.hpp>
#include <llarp/util/bits.hpp>
#include <llarp/util/buffer.hpp>
#include <llarp/util/types.hpp>

#include <set>
#include <optional>
#include <stdexcept>
#include <string>

namespace llarp
{
  struct IPRange
  {
    using Addr_t = net::ipv6addr_t;
    Addr_t addr = {0};
    Addr_t netmask_bits = {0};

    constexpr IPRange() = default;

    constexpr IPRange(Addr_t address, Addr_t netmask)
        : addr{std::move(address)}, netmask_bits{std::move(netmask)}
    {}

    explicit IPRange(std::string _range);

    static IPRange
    V4MappedRange();

    static IPRange
    FromIPv4(byte_t a, byte_t b, byte_t c, byte_t d, byte_t mask);

    static IPRange
    FromIPv4(net::ipv4addr_t addr, net::ipv4addr_t netmask);

    /// return true if this iprange is in the IPv4 mapping range for containing ipv4 addresses
    bool
    IsV4() const;

    /// get address family
    int
    Family() const;

    /// return the number of bits set in the hostmask
    int
    HostmaskBits() const;

    /// return true if our range and other intersect
    bool
    operator*(const IPRange& other) const;

    /// return true if the other range is inside our range
    bool
    Contains(const IPRange& other) const;

    /// return true if ip is contained in this ip range
    constexpr bool
    Contains(const Addr_t& ip) const
    {
      return (addr & netmask_bits) == (ip & netmask_bits);
    }

    /// return true if we are a ipv4 range and contains this ip
    bool
    Contains(const net::ipv4addr_t& ip) const;

    net::ipaddr_t
    BaseAddr() const;

    bool
    Contains(const net::ipaddr_t& ip) const;

    /// get the highest address on this range
    Addr_t
    HighestAddr() const;

    bool
    operator<(const IPRange& other) const;

    bool
    operator==(const IPRange& other) const;

    std::string
    ToString() const;

    std::string
    BaseAddressString() const;

    std::string
    NetmaskString() const;

    bool
    FromString(std::string str);

    /// Finds a free private use range not overlapping the given ranges.
    static std::optional<IPRange>
    FindPrivateRange(const std::set<IPRange>& excluding);
  };

  template <>
  constexpr inline bool IsToStringFormattable<IPRange> = true;

}  // namespace llarp

namespace std
{
  template <>
  struct hash<llarp::IPRange>
  {
    size_t
    operator()(const llarp::IPRange& range) const
    {
      const auto str = range.ToString();
      return std::hash<std::string>{}(str);
    }
  };
}  // namespace std
