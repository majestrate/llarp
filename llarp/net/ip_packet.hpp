#pragma once

#include <llarp/encoding/endian.hpp>
#include <cstdint>
#include <llarp/constants/proto.hpp>
#include <llarp/ev/ev.hpp>
#include <llarp/net/net_int.hpp>
#include <llarp/net/net.hpp>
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

  using ip_header = std::conditional_t<llarp::little_endian, ip_header_le, ip_header_be>;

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
      std::conditional_t<llarp::little_endian, ipv6_header_preamble_le, ipv6_header_preamble_be>;

  static_assert(sizeof(ipv6_header_preamble) == 4);

  struct ipv6_header
  {
    uint32_t vtc_flow;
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
    llarp_time_t timestamp{0s};
    std::vector<byte_t> _buf;

    /// throws a std::range_error if memory access at offset is out of bounds.
    void
    bounds_check(size_t start_offset, size_t access_size = 1) const;

   public:
    IPPacket();
    /// create an ip packet buffer of all zeros of size sz
    explicit IPPacket(size_t sz);
    /// create an ip packet from a view
    explicit IPPacket(byte_view_t);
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

    static IPPacket
    make_udp(SockAddr src, SockAddr dst, std::span<const byte_t> udp_body);

    static IPPacket
    make_icmp_reply(const net::IPPacket& pkt);

    bool
    Load(std::span<const byte_t> buf);

    std::span<const byte_t>
    ConstBuffer() const;

    /// steal the underlying vector
    std::vector<byte_t>
    steal();

    /// resize underlying buffer.
    void
    truncate(size_t sz);

    byte_t*
    data();

    const byte_t*
    data() const;

    constexpr size_t
    capacity() const
    {
      return _max_size;
    }

    size_t
    size() const;

    bool
    empty() const;

    byte_view_t
    view() const;

    size_t
    payload_offset() const;

    const byte_t&
    icmp_type() const;

    const byte_t&
    icmp_code() const;

    byte_t&
    icmp_type();

    byte_t&
    icmp_code();

    uint16_t
    icmp_checksum() const;

    void
    set_icmp_checksum(uint16_t checksum);

    struct CompareSize
    {
      bool
      operator()(const IPPacket& left, const IPPacket& right);
    };

    struct CompareOrder
    {
      bool
      operator()(const IPPacket& left, const IPPacket& right) const;
    };

    int
    Version() const;

    byte_t
    protocol() const;

    bool
    IsV4() const;

    bool
    IsV6() const;

    service::ProtocolType
    ServiceProtocol() const;

    int
    AF() const;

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

    net::ipaddr_t
    srcaddr() const;

    net::ipaddr_t
    dstaddr() const;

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

    std::optional<std::span<const byte_t>>
    L4Buffer() const;

    std::optional<OwnedBuffer>
    L4OwnedBuffer() const;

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

    /// Return the 2-bit RFC 3168 ECN codepoint (0..3) of this IPv4/IPv6 packet, or 0 if invalid.
    uint8_t
    ECN() const noexcept;

    /// RFC 3168 / RFC 6040 CE marking: if this IPv4/IPv6 packet is ECN-capable (ECT(0), ECT(1),
    /// or CE), set its ECN field to CE (0b11) (updating the IPv4 header checksum incrementally)
    /// and return true. Returns false if Not-ECT or not a valid IPv4/IPv6 packet.
    bool
    MarkECNCE() noexcept;

    /// Apply 1-bit tunnel egress ECN decapsulation:
    /// - `ce_marked == false`: leave inner packet untouched and return true.
    /// - `ce_marked == true` with ECN-capable inner packet (ECT(0)/ECT(1)/CE): mark inner packet
    ///   CE and return true.
    /// - `ce_marked == true` with Not-ECT (or invalid) inner packet: return false (drop).
    bool
    ApplyTunnelECN(bool ce_marked) noexcept;

    /// make an icmp unreachable reply packet based of this ip packet
    std::optional<IPPacket>
    MakeICMPUnreachable() const;

    std::shared_ptr<vpn::IPacketSink> reply_sink;
  };

  /// generate ip checksum
  uint16_t
  ipchksum(const byte_t* buf, size_t sz, uint32_t sum = 0);

  /// Extract the 2-bit RFC 3168 ECN codepoint (0..3) from raw IPv4/IPv6 packet bytes,
  /// returning 0 (Not-ECT) if truncated or neither IPv4 nor IPv6.
  uint8_t
  ExtractPacketECN(std::span<const byte_t> pkt) noexcept;

  /// Return true if `pkt` is a well-formed, unfragmented IPv4 or IPv6 TCP packet carrying
  /// zero TCP payload bytes and at least one control flag (ACK/SYN/FIN/RST) within 128 bytes.
  bool
  IsSmallTCPControlPacket(std::span<const byte_t> pkt) noexcept;

}  // namespace llarp::net
