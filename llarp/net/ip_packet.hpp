#pragma once

#include <oxenc/endian.h>
#include <cstdint>
#include <llarp/constants/proto.hpp>
#include <llarp/ev/ev.hpp>
#include "net_int.hpp"
#include "net.hpp"
#include <llarp/util/buffer.hpp>
#include <llarp/util/time.hpp>
#include <memory>
#include <llarp/service/protocol_type.hpp>
#include <stdexcept>
#include <utility>

namespace llarp::vpn
{
  class IPacketSink;
}  // namespace llarp::vpn

namespace llarp::net
{
  struct ip_header_le
  {
    uint8_t ihl : 4;
    uint8_t version : 4;
    uint8_t tos;
    uint16_t tot_len;
    uint16_t id;
    uint16_t frag_off;
    uint8_t ttl;
    uint8_t protocol;
    uint16_t check;
    uint32_t saddr;
    uint32_t daddr;
  };

  struct ip_header_be
  {
    uint8_t version : 4;
    uint8_t ihl : 4;
    uint8_t tos;
    uint16_t tot_len;
    uint16_t id;
    uint16_t frag_off;
    uint8_t ttl;
    uint8_t protocol;
    uint16_t check;
    uint32_t saddr;
    uint32_t daddr;
  };

  using ip_header = std::conditional_t<oxenc::little_endian, ip_header_le, ip_header_be>;

  static_assert(sizeof(ip_header) == 20);

  struct ipv6_header_preamble_le
  {
    unsigned char pad_small : 4;
    unsigned char version : 4;
    uint8_t pad[3];
  };

  struct ipv6_header_preamble_be
  {
    unsigned char version : 4;
    unsigned char pad_small : 4;
    uint8_t pad[3];
  };

  using ipv6_header_preamble =
      std::conditional_t<oxenc::little_endian, ipv6_header_preamble_le, ipv6_header_preamble_be>;

  static_assert(sizeof(ipv6_header_preamble) == 4);

  struct ipv6_header
  {
    union
    {
      ipv6_header_preamble preamble;
      uint32_t flowlabel;
    } preamble;

    uint16_t payload_len;
    uint8_t protocol;
    uint8_t hoplimit;
    in6_addr srcaddr;
    in6_addr dstaddr;
    llarp::nuint32_t
    FlowLabel() const;

    /// put 20 bit truncated flow label network order
    void
    FlowLabel(llarp::nuint32_t label);
  };

  static_assert(sizeof(ipv6_header) == 40);

  /// "well known" ip protocols
  /// TODO: extend this to non "well known values"
  enum class IPProtocol : uint8_t
  {
    ICMP = 0x01,
    IGMP = 0x02,
    IPIP = 0x04,
    TCP = 0x06,
    UDP = 0x11,
    GRE = 0x2F,
    ICMP6 = 0x3A,
    OSFP = 0x59,
    PGM = 0x71,
  };

  /// get string representation of this protocol
  /// throws std::invalid_argument if we don't know the name of this ip protocol
  std::string
  IPProtocolName(IPProtocol proto);

  /// parse a string to an ip protocol
  /// throws std::invalid_argument if cannot be parsed
  IPProtocol
  ParseIPProtocol(std::string data);

  /// an Packet
  struct IPPacket
  {
    static constexpr size_t _max_size =
        constants::service_proto_message_max_size - constants::service_proto_message_overhead;
    llarp_time_t timestamp;
    std::vector<byte_t> _buf;

    /// throws a std::range_error if memory access at offset is out of bounds.
    void
    bounds_check(size_t start_offset, size_t access_size = 1) const
    {
      if (start_offset > _buf.size() || access_size > _buf.size() - start_offset)
        throw std::range_error{fmt::format(
            "IPacket::bounds_check(): {} + {} > {}", start_offset, access_size, _buf.size())};
    }

   public:
    IPPacket() : IPPacket{size_t{}}
    {}
    /// create an ip packet buffer of all zeros of size sz
    explicit IPPacket(size_t sz);
    /// create an ip packet from a view
    explicit IPPacket(byte_view_t);
    explicit IPPacket(std::span<const byte_t> pkt) : IPPacket{byte_view_t{pkt.data(), pkt.size()}}
    {}
    /// create an ip packet from a vector we then own
    IPPacket(std::vector<byte_t>&&);

    ~IPPacket() = default;

    static constexpr size_t MaxSize = _max_size;
    static constexpr size_t MinSize = 20;

    static IPPacket
    make_udp(
        net::ipaddr_t srcaddr,
        net::port_t srcport,
        net::ipaddr_t dstaddr,
        net::port_t dstport,
        std::span<const byte_t> udp_body);

    static inline IPPacket
    make_udp(SockAddr src, SockAddr dst, std::span<const byte_t> udp_body)
    {
      return make_udp(src.getIP(), src.port(), dst.getIP(), dst.port(), udp_body);
    }

    static IPPacket
    make_icmp_reply(const net::IPPacket& pkt);

    inline bool
    Load(std::span<const byte_t> buf)
    {
      _buf.assign(buf.begin(), buf.end());
      if (size() < MinSize)
      {
        _buf.resize(0);
        return false;
      }
      if (Version() == 4)
      {
        const size_t ihl = size_t{Header()->ihl} * 4;
        if (ihl < sizeof(ip_header) || ihl > size())
        {
          _buf.resize(0);
          return false;
        }
      }
      else if (Version() == 6 && size() < sizeof(ipv6_header))
      {
        _buf.resize(0);
        return false;
      }
      return true;
    }

    inline std::span<const byte_t>
    ConstBuffer() const
    {
      return {_buf.data(), _buf.size()};
    }

    /// steal the underlying vector
    inline std::vector<byte_t>
    steal()
    {
      std::vector<byte_t> buf;
      buf.resize(0);
      std::swap(_buf, buf);
      return buf;
    }

    /// resize underlying buffer.
    inline void
    truncate(size_t sz)
    {
      _buf.resize(sz);
    }

    inline byte_t*
    data()
    {
      return _buf.data();
    }

    inline const byte_t*
    data() const
    {
      return _buf.data();
    }

    constexpr size_t
    capacity() const
    {
      return _max_size;
    }

    inline size_t
    size() const
    {
      return _buf.size();
    }

    inline bool
    empty() const
    {
      return _buf.empty();
    }

    byte_view_t
    view() const;

    inline size_t
    payload_offset() const
    {
      size_t offset{};
      if (IsV4())
      {
        const size_t ihl = size_t{Header()->ihl} * 4;
        if (ihl < sizeof(ip_header))
          throw std::range_error{"IPPacket::payload_offset(): invalid IPv4 ihl"};
        offset = ihl;
      }
      else if (IsV6())
      {
        offset = sizeof(ipv6_header);
      }
      else
      {
        throw std::range_error{"IPPacket::payload_offset(): invalid IP version"};
      }
      bounds_check(offset);
      return offset;
    }

    inline const byte_t&
    icmp_type() const
    {
      return view()[payload_offset()];
    }

    inline const byte_t&
    icmp_code() const
    {
      const auto off = payload_offset();
      bounds_check(off + 1);
      return view()[off + 1];
    }

    inline byte_t&
    icmp_type()
    {
      return _buf[payload_offset()];
    }

    inline byte_t&
    icmp_code()
    {
      const auto off = payload_offset();
      bounds_check(off + 1);
      return _buf[off + 1];
    }

    inline const uint16_t&
    icmp_checksum() const
    {
      const auto off = payload_offset();
      bounds_check(off + 2, sizeof(uint16_t));
      const byte_t* ptr = view().data() + off + 2;
      return *reinterpret_cast<const uint16_t*>(ptr);
    }

    inline uint16_t*
    icmp_checksum()
    {
      const auto off = payload_offset();
      bounds_check(off + 2, sizeof(uint16_t));
      byte_t* ptr = data() + off + 2;
      return reinterpret_cast<uint16_t*>(ptr);
    }

    struct CompareSize
    {
      bool
      operator()(const IPPacket& left, const IPPacket& right)
      {
        return left.size() < right.size();
      }
    };

    struct CompareOrder
    {
      bool
      operator()(const IPPacket& left, const IPPacket& right) const
      {
        return left.timestamp > right.timestamp;
      }
    };

    inline ip_header*
    Header()
    {
      return reinterpret_cast<ip_header*>(data());
    }

    inline const ip_header*
    Header() const
    {
      return reinterpret_cast<const ip_header*>(data());
    }

    inline ipv6_header*
    HeaderV6()
    {
      return reinterpret_cast<ipv6_header*>(data());
    }

    inline const ipv6_header*
    HeaderV6() const
    {
      return reinterpret_cast<const ipv6_header*>(data());
    }

    inline int
    Version() const
    {
      if (_buf.empty())
        return 0;
      return Header()->version;
    }

    inline byte_t
    protocol() const
    {
      if (IsV4())
        return Header()->protocol;
      if (IsV6())
        return HeaderV6()->protocol;
      return 0;
    }

    inline bool
    IsV4() const
    {
      return _buf.size() >= sizeof(ip_header) && Version() == 4;
    }

    inline bool
    IsV6() const
    {
      return _buf.size() >= sizeof(ipv6_header) && Version() == 6;
    }

    inline service::ProtocolType
    ServiceProtocol() const
    {
      if (IsV4())
        return service::ProtocolType::TrafficV4;
      if (IsV6())
        return service::ProtocolType::TrafficV6;

      return service::ProtocolType::Control;
    }

    inline int
    AF() const
    {
      if (IsV4())
        return AF_INET;
      if (IsV6())
        return AF_INET6;
      return AF_UNSPEC;
    }

    net::ipv6addr_t
    srcv6() const;

    net::ipv6addr_t
    dstv6() const;

    net::ipv4addr_t
    srcv4() const;

    net::ipv4addr_t
    dstv4() const;

    net::ipv6addr_t
    src4to6() const;

    net::ipv6addr_t
    dst4to6() const;

    net::ipv6addr_t
    src4to6Lan() const;

    net::ipv6addr_t
    dst4to6Lan() const;

    inline net::ipaddr_t
    srcaddr() const
    {
      if (IsV4())
        return srcv4();
      else if (IsV6())
        return srcv6();
      else
        throw std::runtime_error{"invalid ip packet"};
    }

    inline net::ipaddr_t
    dstaddr() const
    {
      if (IsV4())
        return dstv4();
      else if (IsV6())
        return dstv6();
      else
        throw std::runtime_error{"invalid ip packet"};
    }

    SockAddr
    src() const;

    SockAddr
    dst() const;

    /// get destination port if applicable
    std::optional<nuint16_t>
    DstPort() const;

    /// get source port if applicable
    std::optional<nuint16_t>
    SrcPort() const;

    /// get pointer and size of layer 4 data
    std::optional<std::pair<const char*, size_t>>
    L4Data() const;

    inline std::optional<std::span<const byte_t>>
    L4Buffer() const
    {
      if (auto data = L4Data())
        return std::span<const byte_t>{reinterpret_cast<const byte_t*>(data->first), data->second};
      return std::nullopt;
    }

    inline std::optional<OwnedBuffer>
    L4OwnedBuffer() const
    {
      if (auto data = L4Data())
        return OwnedBuffer{reinterpret_cast<const byte_t*>(data->first), data->second};
      return std::nullopt;
    }

    void
    UpdateIPv4Address(nuint32_t src, nuint32_t dst);

    void
    UpdateIPv6Address(
        net::ipv6addr_t src,
        net::ipv6addr_t dst,
        std::optional<net::flowlabel_t> flowlabel = std::nullopt);

    /// set addresses to zero and recacluate checksums
    void
    ZeroAddresses(std::optional<net::flowlabel_t> flowlabel = std::nullopt);

    /// zero out source address
    void
    ZeroSourceAddress(std::optional<net::flowlabel_t> flowlabel = std::nullopt);

    /// make an icmp unreachable reply packet based of this ip packet
    std::optional<IPPacket>
    MakeICMPUnreachable() const;

    std::shared_ptr<vpn::IPacketSink> reply_sink;
  };

  /// generate ip checksum
  uint16_t
  ipchksum(const byte_t* buf, size_t sz, uint32_t sum = 0);

}  // namespace llarp::net
