#include <llarp/util/alloc.h>
#include <llarp/net/ip_packet.hpp>
#include <llarp/net/ip.hpp>
#include <llarp/net/net_int.hpp>
#include <llarp/constants/net.hpp>
#include <llarp/util/buffer.hpp>
#include <llarp/util/logging.hpp>
#include <llarp/util/mem.hpp>
#include <llarp/util/str.hpp>
#include <netinet/in.h>

#include <llarp/encoding/endian.hpp>

#include <algorithm>
#include <map>

namespace llarp::net
{
  static auto logcat = log::Cat("net");

  constexpr uint32_t ipv6_flowlabel_mask = 0b0000'0000'0000'1111'1111'1111'1111'1111;

  std::span<const byte_t>
  IPPacket::ConstBuffer() const
  {
    return {_buf.data(), _buf.size()};
  }

  std::vector<byte_t>
  IPPacket::steal()
  {
    std::vector<byte_t> buf;
    buf.resize(0);
    std::swap(_buf, buf);
    return buf;
  }

  void
  IPPacket::truncate(size_t sz)
  {
    _buf.resize(sz);
  }

  byte_t*
  IPPacket::data()
  {
    return _buf.data();
  }

  const byte_t*
  IPPacket::data() const
  {
    return _buf.data();
  }

  size_t
  IPPacket::size() const
  {
    return _buf.size();
  }

  bool
  IPPacket::empty() const
  {
    return _buf.empty();
  }

  const byte_t&
  IPPacket::icmp_type() const
  {
    return view()[payload_offset()];
  }

  const byte_t&
  IPPacket::icmp_code() const
  {
    const auto off = payload_offset();
    bounds_check(off + 1);
    return view()[off + 1];
  }

  byte_t&
  IPPacket::icmp_type()
  {
    return _buf[payload_offset()];
  }

  byte_t&
  IPPacket::icmp_code()
  {
    const auto off = payload_offset();
    bounds_check(off + 1);
    return _buf[off + 1];
  }

  const uint16_t&
  IPPacket::icmp_checksum() const
  {
    const auto off = payload_offset();
    bounds_check(off + 2, sizeof(uint16_t));
    const byte_t* ptr = view().data() + off + 2;
    return *reinterpret_cast<const uint16_t*>(ptr);
  }

  uint16_t*
  IPPacket::icmp_checksum()
  {
    const auto off = payload_offset();
    bounds_check(off + 2, sizeof(uint16_t));
    byte_t* ptr = data() + off + 2;
    return reinterpret_cast<uint16_t*>(ptr);
  }

  bool
  IPPacket::CompareSize::operator()(const IPPacket& left, const IPPacket& right)
  {
    return left.size() < right.size();
  }

  bool
  IPPacket::CompareOrder::operator()(const IPPacket& left, const IPPacket& right) const
  {
    return left.timestamp > right.timestamp;
  }

  ip_header*
  IPPacket::Header()
  {
    return reinterpret_cast<ip_header*>(data());
  }

  const ip_header*
  IPPacket::Header() const
  {
    return reinterpret_cast<const ip_header*>(data());
  }

  ipv6_header*
  IPPacket::HeaderV6()
  {
    return reinterpret_cast<ipv6_header*>(data());
  }

  const ipv6_header*
  IPPacket::HeaderV6() const
  {
    return reinterpret_cast<const ipv6_header*>(data());
  }

  int
  IPPacket::Version() const
  {
    if (_buf.empty())
      return 0;
    return Header()->version;
  }

  byte_t
  IPPacket::protocol() const
  {
    if (IsV4())
      return Header()->protocol;
    if (IsV6())
      return HeaderV6()->protocol;
    return 0;
  }

  bool
  IPPacket::IsV4() const
  {
    return _buf.size() >= sizeof(ip_header) && Version() == 4;
  }

  bool
  IPPacket::IsV6() const
  {
    return _buf.size() >= sizeof(ipv6_header) && Version() == 6;
  }

  service::ProtocolType
  IPPacket::ServiceProtocol() const
  {
    if (IsV4())
      return service::ProtocolType::TrafficV4;
    if (IsV6())
      return service::ProtocolType::TrafficV6;

    return service::ProtocolType::Control;
  }

  int
  IPPacket::AF() const
  {
    if (IsV4())
      return AF_INET;
    if (IsV6())
      return AF_INET6;
    return AF_UNSPEC;
  }

  net::ipaddr_t
  IPPacket::srcaddr() const
  {
    if (IsV4())
      return srcv4();
    else if (IsV6())
      return srcv6();
    else
      throw std::runtime_error{"invalid ip packet"};
  }

  net::ipaddr_t
  IPPacket::dstaddr() const
  {
    if (IsV4())
      return dstv4();
    else if (IsV6())
      return dstv6();
    else
      throw std::runtime_error{"invalid ip packet"};
  }

  std::optional<std::span<const byte_t>>
  IPPacket::L4Buffer() const
  {
    if (auto data = L4Data())
      return std::span<const byte_t>{reinterpret_cast<const byte_t*>(data->first), data->second};
    return std::nullopt;
  }

  std::optional<OwnedBuffer>
  IPPacket::L4OwnedBuffer() const
  {
    if (auto data = L4Data())
      return OwnedBuffer{reinterpret_cast<const byte_t*>(data->first), data->second};
    return std::nullopt;
  }

  bool
  IPPacket::Load(std::span<const byte_t> buf)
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

  size_t
  IPPacket::payload_offset() const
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

  /// get 20 bit truncated flow label in network order
  llarp::nuint32_t
  ipv6_header::FlowLabel() const
  {
    return llarp::nuint32_t{preamble.flowlabel & htonl(ipv6_flowlabel_mask)};
  }

  /// put 20 bit truncated flow label network order
  void
  ipv6_header::FlowLabel(llarp::nuint32_t label)
  {
    // the ipv6 flow label is the last 20 bits in the first 32 bits of the header
    preamble.flowlabel =
        (htonl(ipv6_flowlabel_mask) & label.n) | (preamble.flowlabel & htonl(~ipv6_flowlabel_mask));
  };

  std::string
  IPProtocolName(IPProtocol proto)
  {
    if (const auto* ent = ::getprotobynumber(static_cast<uint8_t>(proto)))
    {
      return ent->p_name;
    }
    throw std::invalid_argument{
        "cannot determine protocol name for ip proto '" + std::to_string(static_cast<int>(proto))
        + "'"};
  }

  IPProtocol
  ParseIPProtocol(std::string data)
  {
    if (const auto* ent = ::getprotobyname(data.c_str()))
    {
      return static_cast<IPProtocol>(ent->p_proto);
    }
    if (data.starts_with("0x"))
    {
      if (const int intVal = std::stoi(data.substr(2), nullptr, 16); intVal > 0)
        return static_cast<IPProtocol>(intVal);
    }
    throw std::invalid_argument{"no such ip protocol: '" + data + "'"};
  }
  inline static uint32_t*
  in6_uint32_ptr(in6_addr& addr)
  {
    return (uint32_t*)addr.s6_addr;
  }

  inline static const uint32_t*
  in6_uint32_ptr(const in6_addr& addr)
  {
    return (uint32_t*)addr.s6_addr;
  }

  net::ipv6addr_t
  IPPacket::srcv6() const
  {
    if (IsV6())
    {
      net::ipv6addr_t x{};
      std::ranges::copy(HeaderV6()->srcaddr.s6_addr, reinterpret_cast<uint8_t*>(&x.n));
      return x;
    }

    return ExpandV4(srcv4());
  }

  net::ipv6addr_t
  IPPacket::dstv6() const
  {
    if (IsV6())
    {
      net::ipv6addr_t x{};
      std::ranges::copy(HeaderV6()->dstaddr.s6_addr, reinterpret_cast<uint8_t*>(&x.n));
      return x;
    }

    return ExpandV4(dstv4());
  }

  IPPacket::IPPacket(byte_view_t view)
  {
    Load({view.data(), view.size()});
  }

  IPPacket::IPPacket(size_t sz)
  {
    if (sz and sz < MinSize)
      throw std::invalid_argument{"buffer size is too small to hold an ip packet"};
    _buf.resize(sz);
  }

  SockAddr
  IPPacket::src() const
  {
    const auto port = SrcPort().value_or(net::port_t{});

    if (IsV4())
      return SockAddr{srcv4(), port};
    else
      return SockAddr{srcv6(), port};
  }

  SockAddr
  IPPacket::dst() const
  {
    const auto port = DstPort().value_or(net::port_t{});
    if (IsV4())
      return SockAddr{dstv4(), port};
    else
      return SockAddr{dstv6(), port};
  }

  IPPacket::IPPacket(std::vector<byte_t>&& stolen) : _buf{std::move(stolen)}
  {
    if (size() < MinSize
        || (Version() == 4
            && (size_t{Header()->ihl} * 4 < sizeof(ip_header)
                || size_t{Header()->ihl} * 4 > size()))
        || (Version() == 6 && size() < sizeof(ipv6_header)))
      _buf.resize(0);
  }

  byte_view_t
  IPPacket::view() const
  {
    return byte_view_t{data(), size()};
  }

  namespace
  {
    std::optional<size_t>
    packet_header_size(const IPPacket& pkt)
    {
      if (pkt.IsV4())
      {
        const size_t ihl = size_t{pkt.Header()->ihl} * 4;
        if (ihl < sizeof(ip_header) || ihl > pkt.size())
          return std::nullopt;
        return ihl;
      }
      if (pkt.IsV6())
        return sizeof(ipv6_header);
      return std::nullopt;
    }
  }  // namespace

  std::optional<nuint16_t>
  IPPacket::DstPort() const
  {
    const auto hdr_sz = packet_header_size(*this);
    if (!hdr_sz)
      return std::nullopt;
    switch (IPProtocol{protocol()})
    {
      case IPProtocol::TCP:
      case IPProtocol::UDP:
      {
        if (*hdr_sz + 4 > size())
          return std::nullopt;
        uint16_t port{};
        std::memcpy(&port, data() + *hdr_sz + 2, sizeof(port));
        return nuint16_t{port};
      }
      default:
        return std::nullopt;
    }
  }

  std::optional<nuint16_t>
  IPPacket::SrcPort() const
  {
    const auto hdr_sz = packet_header_size(*this);
    if (!hdr_sz)
      return std::nullopt;
    switch (IPProtocol{protocol()})
    {
      case IPProtocol::TCP:
      case IPProtocol::UDP:
      {
        if (*hdr_sz + 2 > size())
          return std::nullopt;
        uint16_t port{};
        std::memcpy(&port, data() + *hdr_sz, sizeof(port));
        return nuint16_t{port};
      }
      default:
        return std::nullopt;
    }
  }

  net::ipv4addr_t
  IPPacket::srcv4() const
  {
    return net::ipv4addr_t{Header()->saddr};
  }

  net::ipv4addr_t
  IPPacket::dstv4() const
  {
    return net::ipv4addr_t{Header()->daddr};
  }

  net::ipv6addr_t
  IPPacket::dst4to6() const
  {
    return ExpandV4(dstv4());
  }

  net::ipv6addr_t
  IPPacket::src4to6() const
  {
    return ExpandV4(srcv4());
  }

  net::ipv6addr_t
  IPPacket::dst4to6Lan() const
  {
    return ExpandV4Lan(dstv4());
  }

  net::ipv6addr_t
  IPPacket::src4to6Lan() const
  {
    return ExpandV4Lan(srcv4());
  }

  uint16_t
  ipchksum(const byte_t* buf, size_t sz, uint32_t sum)
  {
    while (sz > 1)
    {
      sum += *(const uint16_t*)buf;
      sz -= sizeof(uint16_t);
      buf += sizeof(uint16_t);
    }
    if (sz != 0)
    {
      uint16_t x = 0;

      *(byte_t*)&x = *(const byte_t*)buf;
      sum += x;
    }

    // only need to do it 2 times to be sure
    // proof: 0xFFff + 0xFFff = 0x1FFfe -> 0xFFff
    sum = (sum & 0xFFff) + (sum >> 16);
    sum += sum >> 16;

    return uint16_t((~sum) & 0xFFff);
  }

#define ADD32CS(x) ((uint32_t)(x & 0xFFff) + (uint32_t)(x >> 16))
#define SUB32CS(x) ((uint32_t)((~x) & 0xFFff) + (uint32_t)((~x) >> 16))

  static nuint16_t
  deltaIPv4Checksum(
      nuint16_t old_sum,
      nuint32_t old_src_ip,
      nuint32_t old_dst_ip,
      nuint32_t new_src_ip,
      nuint32_t new_dst_ip)
  {
    uint32_t sum = uint32_t(old_sum.n) + ADD32CS(old_src_ip.n) + ADD32CS(old_dst_ip.n)
        + SUB32CS(new_src_ip.n) + SUB32CS(new_dst_ip.n);

    // only need to do it 2 times to be sure
    // proof: 0xFFff + 0xFFff = 0x1FFfe -> 0xFFff
    sum = (sum & 0xFFff) + (sum >> 16);
    sum += sum >> 16;

    return nuint16_t{uint16_t(sum & 0xFFff)};
  }

  static nuint16_t
  deltaIPv6Checksum(
      nuint16_t old_sum,
      const uint32_t old_src_ip[4],
      const uint32_t old_dst_ip[4],
      const uint32_t new_src_ip[4],
      const uint32_t new_dst_ip[4])
  {
    /* we don't actually care in what way integers are arranged in memory
     * internally */
    /* as long as uint16 pairs are swapped in correct direction, result will
     * be correct (assuming there are no gaps in structure) */
    /* we represent 128bit stuff there as 4 32bit ints, that should be more or
     * less correct */
    /* we could do 64bit ints too but then we couldn't reuse 32bit macros and
     * that'd suck for 32bit cpus */
#define ADDN128CS(x) (ADD32CS(x[0]) + ADD32CS(x[1]) + ADD32CS(x[2]) + ADD32CS(x[3]))
#define SUBN128CS(x) (SUB32CS(x[0]) + SUB32CS(x[1]) + SUB32CS(x[2]) + SUB32CS(x[3]))
    uint32_t sum = uint32_t(old_sum.n) + ADDN128CS(old_src_ip) + ADDN128CS(old_dst_ip)
        + SUBN128CS(new_src_ip) + SUBN128CS(new_dst_ip);
#undef ADDN128CS
#undef SUBN128CS

    // only need to do it 2 times to be sure
    // proof: 0xFFff + 0xFFff = 0x1FFfe -> 0xFFff
    sum = (sum & 0xFFff) + (sum >> 16);
    sum += sum >> 16;

    return nuint16_t{uint16_t(sum & 0xFFff)};
  }

#undef ADD32CS
#undef SUB32CS

  static void
  deltaChecksumIPv4TCP(
      byte_t* pld,
      size_t psz,
      size_t fragoff,
      size_t chksumoff,
      nuint32_t oSrcIP,
      nuint32_t oDstIP,
      nuint32_t nSrcIP,
      nuint32_t nDstIP)
  {
    if (fragoff > chksumoff || psz < chksumoff - fragoff + 2)
      return;

    auto check = (nuint16_t*)(pld + chksumoff - fragoff);

    *check = deltaIPv4Checksum(*check, oSrcIP, oDstIP, nSrcIP, nDstIP);
    // usually, TCP checksum field cannot be 0xFFff,
    // because one's complement addition cannot result in 0x0000,
    // and there's inversion in the end;
    // emulate that.
    if (check->n == 0xFFff)
      check->n = 0x0000;
  }

  static void
  deltaChecksumIPv6TCP(
      byte_t* pld,
      size_t psz,
      size_t fragoff,
      size_t chksumoff,
      const uint32_t oSrcIP[4],
      const uint32_t oDstIP[4],
      const uint32_t nSrcIP[4],
      const uint32_t nDstIP[4])
  {
    if (fragoff > chksumoff || psz < chksumoff - fragoff + 2)
      return;

    auto check = (nuint16_t*)(pld + chksumoff - fragoff);

    *check = deltaIPv6Checksum(*check, oSrcIP, oDstIP, nSrcIP, nDstIP);
    // usually, TCP checksum field cannot be 0xFFff,
    // because one's complement addition cannot result in 0x0000,
    // and there's inversion in the end;
    // emulate that.
    if (check->n == 0xFFff)
      check->n = 0x0000;
  }

  static void
  deltaChecksumIPv4UDP(
      byte_t* pld,
      size_t psz,
      size_t fragoff,
      nuint32_t oSrcIP,
      nuint32_t oDstIP,
      nuint32_t nSrcIP,
      nuint32_t nDstIP)
  {
    if (fragoff > 6 || psz < 6 + 2)
      return;

    auto check = (nuint16_t*)(pld + 6);
    if (check->n == 0x0000)
      return;  // 0 is used to indicate "no checksum", don't change

    *check = deltaIPv4Checksum(*check, oSrcIP, oDstIP, nSrcIP, nDstIP);
    // 0 is used to indicate "no checksum"
    // 0xFFff and 0 are equivalent in one's complement math
    // 0xFFff + 1 = 0x10000 -> 0x0001 (same as 0 + 1)
    // infact it's impossible to get 0 with such addition,
    // when starting from non-0 value.
    // inside deltachksum we don't invert so it's safe to skip check there
    // if(check->n == 0x0000)
    //   check->n = 0xFFff;
  }

  static void
  deltaChecksumIPv6UDP(
      byte_t* pld,
      size_t psz,
      size_t fragoff,
      const uint32_t oSrcIP[4],
      const uint32_t oDstIP[4],
      const uint32_t nSrcIP[4],
      const uint32_t nDstIP[4])
  {
    if (fragoff > 6 || psz < 6 + 2)
      return;

    auto check = (nuint16_t*)(pld + 6);
    // 0 is used to indicate "no checksum", don't change
    // even tho this shouldn't happen for IPv6, handle it properly
    // we actually should drop/log 0-checksum packets per spec
    // but that should be done at upper level than this function
    // it's better to do correct thing there regardless
    // XXX or maybe we should change this function to be able to return error?
    // either way that's not a priority
    if (check->n == 0x0000)
      return;

    *check = deltaIPv6Checksum(*check, oSrcIP, oDstIP, nSrcIP, nDstIP);
    // 0 is used to indicate "no checksum"
    // 0xFFff and 0 are equivalent in one's complement math
    // 0xFFff + 1 = 0x10000 -> 0x0001 (same as 0 + 1)
    // infact it's impossible to get 0 with such addition,
    // when starting from non-0 value.
    // inside deltachksum we don't invert so it's safe to skip check there
    // if(check->n == 0x0000)
    //   check->n = 0xFFff;
  }

  void
  IPPacket::UpdateIPv4Address(nuint32_t nSrcIP, nuint32_t nDstIP)
  {
    if (!IsV4())
      return;
    log::debug(logcat, "set src={} dst={}", nSrcIP, nDstIP);

    auto hdr = Header();

    auto oSrcIP = nuint32_t{hdr->saddr};
    auto oDstIP = nuint32_t{hdr->daddr};
    auto* buf = data();
    auto sz = size();
    // L4 checksum
    if (const auto maybe_ihs = packet_header_size(*this); maybe_ihs && *maybe_ihs <= sz)
    {
      const auto ihs = *maybe_ihs;
      auto pld = buf + ihs;
      auto psz = sz - ihs;

      auto fragoff = size_t((ntohs(hdr->frag_off) & 0x1Fff) * 8);

      switch (hdr->protocol)
      {
        case 6:  // TCP
          deltaChecksumIPv4TCP(pld, psz, fragoff, 16, oSrcIP, oDstIP, nSrcIP, nDstIP);
          break;
        case 17:   // UDP
        case 136:  // UDP-Lite - same checksum place, same 0->0xFFff condition
          deltaChecksumIPv4UDP(pld, psz, fragoff, oSrcIP, oDstIP, nSrcIP, nDstIP);
          break;
        case 33:  // DCCP
          deltaChecksumIPv4TCP(pld, psz, fragoff, 6, oSrcIP, oDstIP, nSrcIP, nDstIP);
          break;
      }
    }

    // IPv4 checksum
    auto v4chk = (nuint16_t*)&(hdr->check);
    *v4chk = deltaIPv4Checksum(*v4chk, oSrcIP, oDstIP, nSrcIP, nDstIP);

    // write new IP addresses
    hdr->saddr = nSrcIP.n;
    hdr->daddr = nDstIP.n;
  }

  void
  IPPacket::UpdateIPv6Address(
      net::ipv6addr_t src, net::ipv6addr_t dst, std::optional<net::flowlabel_t> flowlabel)
  {
    if (!IsV6())
      return;
    const size_t ihs = 4 + 4 + 16 + 16;
    const auto sz = _buf.size();
    // XXX should've been checked at upper level?
    if (sz <= ihs)
      return;

    auto hdr = HeaderV6();
    if (flowlabel.has_value())
    {
      // set flow label if desired
      hdr->FlowLabel(*flowlabel);
    }

    const auto oldSrcIP = hdr->srcaddr;
    const auto oldDstIP = hdr->dstaddr;
    const uint32_t* oSrcIP = in6_uint32_ptr(oldSrcIP);
    const uint32_t* oDstIP = in6_uint32_ptr(oldDstIP);

    // IPv6 address
    std::ranges::copy(
        std::span{reinterpret_cast<const uint8_t*>(&src.n), 16}, hdr->srcaddr.s6_addr);
    std::ranges::copy(
        std::span{reinterpret_cast<const uint8_t*>(&dst.n), 16}, hdr->dstaddr.s6_addr);

    const uint32_t* nSrcIP = in6_uint32_ptr(hdr->srcaddr);
    const uint32_t* nDstIP = in6_uint32_ptr(hdr->dstaddr);

    // TODO IPv6 header options
    auto* pld = data() + ihs;
    auto psz = sz - ihs;

    size_t fragoff = 0;
    auto nextproto = hdr->protocol;
    for (;;)
    {
      switch (nextproto)
      {
        case 0:   // Hop-by-Hop Options
        case 43:  // Routing Header
        case 60:  // Destination Options
        {
          if (psz < 2)
            return;
          nextproto = pld[0];
          auto addlen = (size_t(pld[1]) + 1) * 8;
          if (psz < addlen)
            return;
          pld += addlen;
          psz -= addlen;
          break;
        }

        case 44:  // Fragment Header
          /*
 +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
 |  Next Header  |   Reserved    |      Fragment Offset    |Res|M|
 +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
 |                         Identification                        |
 +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
           */
          if (psz < 8)
            return;
          nextproto = pld[0];
          fragoff = (uint16_t(pld[2]) << 8) | (uint16_t(pld[3]) & 0xFC);
          pld += 8;
          psz -= 8;

          // jump straight to payload processing
          if (fragoff != 0)
            goto endprotohdrs;
          break;

        default:
          goto endprotohdrs;
      }
    }
  endprotohdrs:

    switch (nextproto)
    {
      case 6:  // TCP
        deltaChecksumIPv6TCP(pld, psz, fragoff, 16, oSrcIP, oDstIP, nSrcIP, nDstIP);
        break;
      case 17:   // UDP
      case 136:  // UDP-Lite - same checksum place, same 0->0xFFff condition
        deltaChecksumIPv6UDP(pld, psz, fragoff, oSrcIP, oDstIP, nSrcIP, nDstIP);
        break;
      case 33:  // DCCP
        deltaChecksumIPv6TCP(pld, psz, fragoff, 6, oSrcIP, oDstIP, nSrcIP, nDstIP);
        break;
    }
  }

  void
  IPPacket::ZeroAddresses(std::optional<net::flowlabel_t> flowlabel)
  {
    if (IsV4())
    {
      UpdateIPv4Address({0}, {0});
    }
    else if (IsV6())
    {
      UpdateIPv6Address({0}, {0}, flowlabel);
    }
  }

  void
  IPPacket::ZeroSourceAddress(std::optional<net::flowlabel_t> flowlabel)
  {
    if (IsV4())
    {
      UpdateIPv4Address({0}, dstv4());
    }
    else if (IsV6())
    {
      UpdateIPv6Address({0}, dstv6(), flowlabel);
    }
  }

  std::optional<IPPacket>
  IPPacket::MakeICMPUnreachable() const
  {
    if (IsV4())
    {
      constexpr size_t outer_ip_header_size = sizeof(ip_header);
      constexpr size_t icmp_Header_size = 8;
      const size_t inner_ip_header_size = size_t{Header()->ihl} * 4;
      if (inner_ip_header_size < sizeof(ip_header)
          || size() < inner_ip_header_size + icmp_Header_size)
        return std::nullopt;

      const size_t inner_copy_size = inner_ip_header_size + icmp_Header_size;
      const size_t pkt_size = outer_ip_header_size + icmp_Header_size + inner_copy_size;
      net::IPPacket pkt{pkt_size};

      auto* pkt_Header = pkt.Header();
      pkt_Header->version = 4;
      pkt_Header->ihl = 0x05;
      pkt_Header->tos = 0;
      pkt_Header->check = 0;
      pkt_Header->tot_len = htons(static_cast<uint16_t>(pkt_size));
      pkt_Header->saddr = Header()->daddr;
      pkt_Header->daddr = Header()->saddr;
      pkt_Header->protocol = 1;  // ICMP
      pkt_Header->ttl = Header()->ttl;
      pkt_Header->frag_off = htons(0b0100000000000000);

      uint16_t* checksum;
      uint8_t* itr = pkt.data() + outer_ip_header_size;
      uint8_t* icmp_begin = itr;  // type 'destination unreachable'
      *itr++ = 3;
      // code 'Destination host unknown error'
      *itr++ = 7;
      // checksum + unused
      llarp::write_host_as_big<uint32_t>(0, itr);
      checksum = reinterpret_cast<uint16_t*>(itr);
      itr += 4;
      // next hop mtu is ignored but let's put something here anyways just in case tm
      llarp::write_host_as_big<uint16_t>(1500, itr);
      itr += 2;

      // copy ip header and first 8 bytes of datagram for icmp reject
      std::ranges::copy(std::span{data(), inner_copy_size}, itr);
      itr += inner_copy_size;
      // calculate checksum of ip header
      pkt_Header->check = ipchksum(pkt.data(), outer_ip_header_size);
      const auto icmp_size = std::distance(icmp_begin, itr);
      // calculate icmp checksum
      *checksum = ipchksum(icmp_begin, icmp_size);
      return pkt;
    }
    return std::nullopt;
  }

  std::optional<std::pair<const char*, size_t>>
  IPPacket::L4Data() const
  {
    if (!IsV4())
      return std::nullopt;
    const auto* hdr = Header();
    size_t l4_HeaderSize = 0;
    if (hdr->protocol == 0x11)
    {
      l4_HeaderSize = 8;
    }
    else
      return std::nullopt;

    const size_t ip_hdr_len = size_t{hdr->ihl} * 4;
    // check for invalid size
    if (ip_hdr_len < sizeof(ip_header) || size() < ip_hdr_len + l4_HeaderSize)
      return std::nullopt;

    const uint8_t* ptr = data() + (ip_hdr_len + l4_HeaderSize);
    return std::make_pair(reinterpret_cast<const char*>(ptr), std::distance(ptr, data() + size()));
  }

  namespace
  {
    IPPacket
    make_ip4_udp(
        net::ipv4addr_t srcaddr,
        net::port_t srcport,
        net::ipv4addr_t dstaddr,
        net::port_t dstport,
        std::span<const byte_t> udp_data)
    {
      constexpr auto pkt_overhead = constants::udp_header_bytes + constants::ip_header_min_bytes;
      net::IPPacket pkt{udp_data.size() + pkt_overhead};

      auto* hdr = pkt.Header();
      pkt.data()[1] = 0;
      hdr->version = 4;
      hdr->ihl = 5;
      hdr->tot_len = htons(pkt_overhead + udp_data.size());
      hdr->protocol = 0x11;  // udp
      hdr->ttl = 64;
      hdr->frag_off = htons(0b0100000000000000);

      hdr->saddr = srcaddr.n;
      hdr->daddr = dstaddr.n;

      // make udp packet
      uint8_t* ptr = pkt.data() + constants::ip_header_min_bytes;
      std::memcpy(ptr, &srcport.n, 2);
      ptr += 2;
      std::memcpy(ptr, &dstport.n, 2);
      ptr += 2;
      llarp::write_host_as_big(
          static_cast<uint16_t>(udp_data.size() + constants::udp_header_bytes), ptr);
      ptr += 2;
      llarp::write_host_as_big(uint16_t{0}, ptr);  // checksum
      ptr += 2;
      std::ranges::copy(udp_data, ptr);

      hdr->check = 0;
      hdr->check = net::ipchksum(pkt.data(), 20);
      return pkt;
    }
  }  // namespace
  IPPacket
  IPPacket::make_udp(
      net::ipaddr_t srcaddr,
      net::port_t srcport,
      net::ipaddr_t dstaddr,
      net::port_t dstport,
      std::span<const byte_t> udp_data)
  {
    auto getfam = [](auto&& v) {
      if (std::holds_alternative<net::ipv4addr_t>(v))
        return AF_INET;
      else if (std::holds_alternative<net::ipv6addr_t>(v))
        return AF_INET6;
      else
        return AF_UNSPEC;
    };
    auto fam = getfam(srcaddr);
    if (fam != getfam(dstaddr))
      return net::IPPacket{size_t{}};
    if (fam == AF_INET)
    {
      return make_ip4_udp(
          *std::get_if<net::ipv4addr_t>(&srcaddr),
          srcport,
          *std::get_if<net::ipv4addr_t>(&dstaddr),
          dstport,
          udp_data);
    }
    // TODO: ipv6
    return net::IPPacket{size_t{}};
  }

  IPPacket
  IPPacket::make_icmp_reply(const net::IPPacket& pkt)
  {
    net::IPPacket reply_pkt{pkt.size()};
    std::ranges::copy(std::span{pkt.data(), pkt.size()}, reply_pkt.data());
    if (pkt.IsV4())
    {
      reply_pkt.icmp_type() = 0;
      reply_pkt.icmp_code() = 0;
      auto* hdr = reply_pkt.Header();
      hdr->id++;
      hdr->ttl--;
      hdr->frag_off = 0;
      reply_pkt.UpdateIPv4Address(pkt.dstv4(), pkt.srcv4());
      hdr->check = 0;
      hdr->check = ipchksum(reply_pkt.data(), std::min(size_t{hdr->ihl} * 4, pkt.size()));
      auto* check = reply_pkt.icmp_checksum();
      *check = 0;
      *check = ipchksum(
          reply_pkt.data() + reply_pkt.payload_offset(),
          reply_pkt.size() - reply_pkt.payload_offset());
    }
    else if (pkt.IsV6())
    {
      reply_pkt.icmp_type() = 129;
      reply_pkt.icmp_code() = 0;
      reply_pkt.UpdateIPv6Address(pkt.dstv6(), pkt.srcv6());
      auto* check = reply_pkt.icmp_checksum();
      *check = 0;

      std::array<uint8_t, 40> psuedo_hdr{};
      auto* hdr = reply_pkt.HeaderV6();
      auto* ptr = psuedo_hdr.data();
      std::ranges::copy(hdr->srcaddr.s6_addr, ptr);
      ptr += sizeof(in6_addr);
      std::ranges::copy(hdr->dstaddr.s6_addr, ptr);
      ptr += sizeof(in6_addr);
      const auto len =
          ToNet(huint32_t{static_cast<uint32_t>(reply_pkt.size() - reply_pkt.payload_offset())});
      std::ranges::copy(std::span{reinterpret_cast<const byte_t*>(&len.n), sizeof(len.n)}, ptr);
      psuedo_hdr[39] = hdr->protocol;
      const auto psuedo_check = ipchksum(psuedo_hdr.data(), psuedo_hdr.size());

      *check = ipchksum(
          reply_pkt.data() + reply_pkt.payload_offset(),
          reply_pkt.size() - reply_pkt.payload_offset(),
          psuedo_check);
    }

    return reply_pkt;
  }

  void
  IPPacket::bounds_check(size_t start_offset, size_t access_size) const
  {
    if (start_offset > _buf.size() || access_size > _buf.size() - start_offset)
      throw std::range_error{fmt::format(
          "IPacket::bounds_check(): {} + {} > {}", start_offset, access_size, _buf.size())};
  }

  IPPacket::IPPacket() : IPPacket{size_t{}}
  {}

  IPPacket
  IPPacket::make_udp(SockAddr src, SockAddr dst, std::span<const byte_t> udp_body)
  {
    return make_udp(src.getIP(), src.port(), dst.getIP(), dst.port(), udp_body);
  }

}  // namespace llarp::net
