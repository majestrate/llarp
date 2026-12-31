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
#include <limits>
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

  namespace
  {
    ip_header
    read_v4_header(const IPPacket& pkt)
    {
      ip_header hdr{};
      std::memcpy(&hdr, pkt.data(), sizeof(hdr));
      return hdr;
    }

    void
    write_v4_header(IPPacket& pkt, const ip_header& hdr)
    {
      std::memcpy(pkt.data(), &hdr, sizeof(hdr));
    }

    ipv6_header
    read_v6_header(const IPPacket& pkt)
    {
      ipv6_header hdr{};
      std::memcpy(&hdr, pkt.data(), sizeof(hdr));
      return hdr;
    }

    void
    write_v6_header(IPPacket& pkt, const ipv6_header& hdr)
    {
      std::memcpy(pkt.data(), &hdr, sizeof(hdr));
    }

    size_t
    ipv4_ihl_bytes(const IPPacket& pkt)
    {
      return static_cast<size_t>(static_cast<unsigned>(pkt.data()[0]) & 0x0fU) * 4U;
    }
  }  // namespace

  uint16_t
  IPPacket::icmp_checksum() const
  {
    const auto off = payload_offset();
    bounds_check(off + 2, sizeof(uint16_t));
    uint16_t checksum{};
    std::memcpy(&checksum, view().data() + off + 2, sizeof(checksum));
    return checksum;
  }

  void
  IPPacket::set_icmp_checksum(uint16_t checksum)
  {
    const auto off = payload_offset();
    bounds_check(off + 2, sizeof(uint16_t));
    std::memcpy(data() + off + 2, &checksum, sizeof(checksum));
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

  int
  IPPacket::Version() const
  {
    if (_buf.empty())
      return 0;
    return static_cast<int>(static_cast<unsigned>(_buf[0]) >> 4U);
  }

  byte_t
  IPPacket::protocol() const
  {
    if (IsV4())
      return read_v4_header(*this).protocol;
    if (IsV6())
      return read_v6_header(*this).protocol;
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
      const size_t ihl = ipv4_ihl_bytes(*this);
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
      const size_t ihl = ipv4_ihl_bytes(*this);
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
    return llarp::nuint32_t{vtc_flow & htonl(ipv6_flowlabel_mask)};
  }

  /// put 20 bit truncated flow label network order
  void
  ipv6_header::FlowLabel(llarp::nuint32_t label)
  {
    // the ipv6 flow label is the last 20 bits in the first 32 bits of the header
    vtc_flow = (htonl(ipv6_flowlabel_mask) & label.n) | (vtc_flow & htonl(~ipv6_flowlabel_mask));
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
  static std::array<uint32_t, 4>
  in6_to_uint32s(const in6_addr& addr)
  {
    std::array<uint32_t, 4> words{};
    std::memcpy(words.data(), addr.s6_addr, sizeof(words));
    return words;
  }

  net::ipv6addr_t
  IPPacket::srcv6() const
  {
    if (IsV6())
    {
      const auto hdr = read_v6_header(*this);
      net::ipv6addr_t x{};
      std::memcpy(&x.n, hdr.srcaddr.s6_addr, sizeof(hdr.srcaddr.s6_addr));
      return x;
    }

    return ExpandV4(srcv4());
  }

  net::ipv6addr_t
  IPPacket::dstv6() const
  {
    if (IsV6())
    {
      const auto hdr = read_v6_header(*this);
      net::ipv6addr_t x{};
      std::memcpy(&x.n, hdr.dstaddr.s6_addr, sizeof(hdr.dstaddr.s6_addr));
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
            && (ipv4_ihl_bytes(*this) < sizeof(ip_header) || ipv4_ihl_bytes(*this) > size()))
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
        const size_t ihl = ipv4_ihl_bytes(pkt);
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
    return net::ipv4addr_t{read_v4_header(*this).saddr};
  }

  net::ipv4addr_t
  IPPacket::dstv4() const
  {
    return net::ipv4addr_t{read_v4_header(*this).daddr};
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
      uint16_t word{};
      std::memcpy(&word, buf, sizeof(word));
      sum += word;
      sz -= sizeof(uint16_t);
      buf += sizeof(uint16_t);
    }
    if (sz != 0)
    {
      uint16_t x = 0;
      std::memcpy(&x, buf, 1);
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

    byte_t* check_ptr = pld + chksumoff - fragoff;
    uint16_t raw_check{};
    std::memcpy(&raw_check, check_ptr, sizeof(raw_check));

    auto check = deltaIPv4Checksum(nuint16_t{raw_check}, oSrcIP, oDstIP, nSrcIP, nDstIP);
    // usually, TCP checksum field cannot be 0xFFff,
    // because one's complement addition cannot result in 0x0000,
    // and there's inversion in the end;
    // emulate that.
    if (check.n == 0xFFff)
      check.n = 0x0000;
    std::memcpy(check_ptr, &check.n, sizeof(check.n));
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

    byte_t* check_ptr = pld + chksumoff - fragoff;
    uint16_t raw_check{};
    std::memcpy(&raw_check, check_ptr, sizeof(raw_check));

    auto check = deltaIPv6Checksum(nuint16_t{raw_check}, oSrcIP, oDstIP, nSrcIP, nDstIP);
    // usually, TCP checksum field cannot be 0xFFff,
    // because one's complement addition cannot result in 0x0000,
    // and there's inversion in the end;
    // emulate that.
    if (check.n == 0xFFff)
      check.n = 0x0000;
    std::memcpy(check_ptr, &check.n, sizeof(check.n));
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

    byte_t* check_ptr = pld + 6;
    uint16_t raw_check{};
    std::memcpy(&raw_check, check_ptr, sizeof(raw_check));
    if (raw_check == 0x0000)
      return;  // 0 is used to indicate "no checksum", don't change

    auto check = deltaIPv4Checksum(nuint16_t{raw_check}, oSrcIP, oDstIP, nSrcIP, nDstIP);
    std::memcpy(check_ptr, &check.n, sizeof(check.n));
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

    byte_t* check_ptr = pld + 6;
    uint16_t raw_check{};
    std::memcpy(&raw_check, check_ptr, sizeof(raw_check));
    // 0 is used to indicate "no checksum", don't change
    if (raw_check == 0x0000)
      return;

    auto check = deltaIPv6Checksum(nuint16_t{raw_check}, oSrcIP, oDstIP, nSrcIP, nDstIP);
    std::memcpy(check_ptr, &check.n, sizeof(check.n));
  }

  void
  IPPacket::UpdateIPv4Address(nuint32_t nSrcIP, nuint32_t nDstIP)
  {
    if (!IsV4())
      return;
    log::debug(logcat, "set src={} dst={}", nSrcIP, nDstIP);

    ip_header hdr = read_v4_header(*this);

    auto oSrcIP = nuint32_t{hdr.saddr};
    auto oDstIP = nuint32_t{hdr.daddr};
    auto* buf = data();
    auto sz = size();
    // L4 checksum
    if (const auto maybe_ihs = packet_header_size(*this); maybe_ihs && *maybe_ihs <= sz)
    {
      const auto ihs = *maybe_ihs;
      auto pld = buf + ihs;
      auto psz = sz - ihs;

      auto fragoff = size_t((ntohs(hdr.frag_off) & 0x1Fff) * 8);

      switch (hdr.protocol)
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
        default:
          break;
      }
    }

    // IPv4 checksum
    hdr.check = deltaIPv4Checksum(nuint16_t{hdr.check}, oSrcIP, oDstIP, nSrcIP, nDstIP).n;

    // write new IP addresses
    hdr.saddr = nSrcIP.n;
    hdr.daddr = nDstIP.n;
    write_v4_header(*this, hdr);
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

    ipv6_header hdr = read_v6_header(*this);
    if (flowlabel.has_value())
    {
      // set flow label if desired
      hdr.FlowLabel(*flowlabel);
    }

    const auto oSrcIP = in6_to_uint32s(hdr.srcaddr);
    const auto oDstIP = in6_to_uint32s(hdr.dstaddr);

    // IPv6 address
    std::memcpy(hdr.srcaddr.s6_addr, &src.n, 16);
    std::memcpy(hdr.dstaddr.s6_addr, &dst.n, 16);
    write_v6_header(*this, hdr);

    const auto nSrcIP = in6_to_uint32s(hdr.srcaddr);
    const auto nDstIP = in6_to_uint32s(hdr.dstaddr);

    // TODO IPv6 header options
    auto* pld = data() + ihs;
    auto psz = sz - ihs;

    size_t fragoff = 0;
    auto nextproto = hdr.protocol;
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
          fragoff = static_cast<uint16_t>(
              (static_cast<unsigned>(pld[2]) << 8U) | (static_cast<unsigned>(pld[3]) & 0xF8U));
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
        deltaChecksumIPv6TCP(
            pld, psz, fragoff, 16, oSrcIP.data(), oDstIP.data(), nSrcIP.data(), nDstIP.data());
        break;
      case 17:   // UDP
      case 136:  // UDP-Lite - same checksum place, same 0->0xFFff condition
        deltaChecksumIPv6UDP(
            pld, psz, fragoff, oSrcIP.data(), oDstIP.data(), nSrcIP.data(), nDstIP.data());
        break;
      case 33:  // DCCP
        deltaChecksumIPv6TCP(
            pld, psz, fragoff, 6, oSrcIP.data(), oDstIP.data(), nSrcIP.data(), nDstIP.data());
        break;
      default:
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
      const ip_header orig_hdr = read_v4_header(*this);
      const size_t inner_ip_header_size = size_t{orig_hdr.ihl} * 4;
      if (inner_ip_header_size < sizeof(ip_header)
          || size() < inner_ip_header_size + icmp_Header_size)
        return std::nullopt;

      const size_t inner_copy_size = inner_ip_header_size + icmp_Header_size;
      const size_t pkt_size = outer_ip_header_size + icmp_Header_size + inner_copy_size;
      net::IPPacket pkt{pkt_size};

      ip_header pkt_hdr{};
      pkt_hdr.version = 4;
      pkt_hdr.ihl = 0x05;
      pkt_hdr.tos = 0;
      pkt_hdr.check = 0;
      pkt_hdr.tot_len = htons(static_cast<uint16_t>(pkt_size));
      pkt_hdr.saddr = orig_hdr.daddr;
      pkt_hdr.daddr = orig_hdr.saddr;
      pkt_hdr.protocol = 1;  // ICMP
      pkt_hdr.ttl = orig_hdr.ttl;
      pkt_hdr.frag_off = htons(0b0100000000000000);
      write_v4_header(pkt, pkt_hdr);

      uint8_t* itr = pkt.data() + outer_ip_header_size;
      uint8_t* icmp_begin = itr;  // type 'destination unreachable'
      *itr++ = 3;
      // code 'Destination host unknown error'
      *itr++ = 7;
      // checksum + unused
      llarp::write_host_as_big<uint32_t>(0, itr);
      uint8_t* checksum_ptr = itr;
      itr += 4;
      // next hop mtu is ignored but let's put something here anyways just in case tm
      llarp::write_host_as_big<uint16_t>(1500, itr);
      itr += 2;

      // copy ip header and first 8 bytes of datagram for icmp reject
      std::ranges::copy(std::span{data(), inner_copy_size}, itr);
      itr += inner_copy_size;
      // calculate checksum of ip header
      pkt_hdr.check = ipchksum(pkt.data(), outer_ip_header_size);
      write_v4_header(pkt, pkt_hdr);
      const auto icmp_size = static_cast<size_t>(std::distance(icmp_begin, itr));
      // calculate icmp checksum
      const uint16_t icmp_sum = ipchksum(icmp_begin, icmp_size);
      std::memcpy(checksum_ptr, &icmp_sum, sizeof(icmp_sum));
      return pkt;
    }
    return std::nullopt;
  }

  std::optional<std::pair<const char*, size_t>>
  IPPacket::L4Data() const
  {
    if (!IsV4())
      return std::nullopt;
    const ip_header hdr = read_v4_header(*this);
    size_t l4_HeaderSize = 0;
    if (hdr.protocol == 0x11)
    {
      l4_HeaderSize = 8;
    }
    else
      return std::nullopt;

    const size_t ip_hdr_len = size_t{hdr.ihl} * 4;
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
      if (udp_data.size() > std::numeric_limits<uint16_t>::max() - pkt_overhead)
        return IPPacket{};
      net::IPPacket pkt{udp_data.size() + pkt_overhead};

      ip_header hdr{};
      hdr.version = 4;
      hdr.ihl = 5;
      hdr.tos = 0;
      hdr.tot_len = htons(static_cast<uint16_t>(pkt_overhead + udp_data.size()));
      hdr.protocol = 0x11;  // udp
      hdr.ttl = 64;
      hdr.frag_off = htons(0b0100000000000000);
      hdr.saddr = srcaddr.n;
      hdr.daddr = dstaddr.n;
      hdr.check = 0;
      write_v4_header(pkt, hdr);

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

      hdr.check = net::ipchksum(pkt.data(), 20);
      write_v4_header(pkt, hdr);
      return pkt;
    }

    uint16_t
    ipv6_l4_checksum(const ipv6_header& hdr, const byte_t* l4_data, size_t l4_len)
    {
      std::array<uint8_t, 40> pseudo_hdr{};
      auto* ptr = pseudo_hdr.data();
      std::ranges::copy(hdr.srcaddr.s6_addr, ptr);
      ptr += sizeof(in6_addr);
      std::ranges::copy(hdr.dstaddr.s6_addr, ptr);
      ptr += sizeof(in6_addr);
      const auto len = ToNet(huint32_t{static_cast<uint32_t>(l4_len)});
      std::memcpy(ptr, &len.n, sizeof(len.n));
      pseudo_hdr[39] = hdr.protocol;
      const auto pseudo_check = ipchksum(pseudo_hdr.data(), pseudo_hdr.size());
      return ipchksum(l4_data, l4_len, static_cast<uint32_t>(static_cast<uint16_t>(~pseudo_check)));
    }

    IPPacket
    make_ip6_udp(
        net::ipv6addr_t srcaddr,
        net::port_t srcport,
        net::ipv6addr_t dstaddr,
        net::port_t dstport,
        std::span<const byte_t> udp_data)
    {
      const size_t udp_len = constants::udp_header_bytes + udp_data.size();
      if (udp_len > std::numeric_limits<uint16_t>::max())
        return net::IPPacket{size_t{}};

      constexpr auto pkt_overhead = constants::udp_header_bytes + sizeof(ipv6_header);
      net::IPPacket pkt{udp_data.size() + pkt_overhead};

      ipv6_header hdr{};
      hdr.vtc_flow = htonl(uint32_t{6} << 28U);
      hdr.payload_len = htons(static_cast<uint16_t>(udp_len));
      hdr.protocol = static_cast<uint8_t>(IPProtocol::UDP);
      hdr.hoplimit = 64;
      std::memcpy(hdr.srcaddr.s6_addr, &srcaddr.n, sizeof(hdr.srcaddr.s6_addr));
      std::memcpy(hdr.dstaddr.s6_addr, &dstaddr.n, sizeof(hdr.dstaddr.s6_addr));
      write_v6_header(pkt, hdr);

      uint8_t* udp_ptr = pkt.data() + sizeof(ipv6_header);
      uint8_t* ptr = udp_ptr;
      std::memcpy(ptr, &srcport.n, 2);
      ptr += 2;
      std::memcpy(ptr, &dstport.n, 2);
      ptr += 2;
      llarp::write_host_as_big(static_cast<uint16_t>(udp_len), ptr);
      ptr += 2;
      uint8_t* checksum_ptr = ptr;
      llarp::write_host_as_big(uint16_t{0}, ptr);
      ptr += 2;
      std::ranges::copy(udp_data, ptr);

      uint16_t checksum = ipv6_l4_checksum(hdr, udp_ptr, udp_len);
      if (checksum == 0)
        checksum = 0xFFFF;
      std::memcpy(checksum_ptr, &checksum, sizeof(checksum));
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
    if (fam == AF_INET6)
    {
      return make_ip6_udp(
          *std::get_if<net::ipv6addr_t>(&srcaddr),
          srcport,
          *std::get_if<net::ipv6addr_t>(&dstaddr),
          dstport,
          udp_data);
    }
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
      ip_header hdr = read_v4_header(reply_pkt);
      hdr.id++;
      hdr.ttl--;
      hdr.frag_off = 0;
      write_v4_header(reply_pkt, hdr);
      reply_pkt.UpdateIPv4Address(pkt.dstv4(), pkt.srcv4());
      hdr = read_v4_header(reply_pkt);
      hdr.check = 0;
      write_v4_header(reply_pkt, hdr);
      hdr.check = ipchksum(reply_pkt.data(), std::min(size_t{hdr.ihl} * 4, pkt.size()));
      write_v4_header(reply_pkt, hdr);
      reply_pkt.set_icmp_checksum(0);
      reply_pkt.set_icmp_checksum(ipchksum(
          reply_pkt.data() + reply_pkt.payload_offset(),
          reply_pkt.size() - reply_pkt.payload_offset()));
    }
    else if (pkt.IsV6())
    {
      reply_pkt.icmp_type() = 129;
      reply_pkt.icmp_code() = 0;
      reply_pkt.UpdateIPv6Address(pkt.dstv6(), pkt.srcv6());
      reply_pkt.set_icmp_checksum(0);

      const ipv6_header hdr = read_v6_header(reply_pkt);
      const auto off = reply_pkt.payload_offset();
      reply_pkt.set_icmp_checksum(
          ipv6_l4_checksum(hdr, reply_pkt.data() + off, reply_pkt.size() - off));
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

  uint8_t
  ExtractPacketECN(std::span<const byte_t> pkt) noexcept
  {
    if (pkt.empty())
      return 0;
    const auto version = static_cast<uint8_t>(static_cast<unsigned>(pkt[0]) >> 4U);
    if (version == 4U)
    {
      if (pkt.size() < sizeof(ip_header))
        return 0;
      return static_cast<uint8_t>(static_cast<unsigned>(pkt[1]) & 0x03U);
    }
    if (version == 6U)
    {
      if (pkt.size() < sizeof(ipv6_header))
        return 0;
      // IPv6 Traffic Class spans bits [4..11] of the first 32-bit word; its lower 2 ECN bits
      // occupy bits [5:4] of byte 1.
      return static_cast<uint8_t>((static_cast<unsigned>(pkt[1]) >> 4U) & 0x03U);
    }
    return 0;
  }

  uint8_t
  IPPacket::ECN() const noexcept
  {
    return ExtractPacketECN(ConstBuffer());
  }

  bool
  IPPacket::MarkECNCE() noexcept
  {
    if (IsV4())
    {
      const uint8_t oldTos = _buf[1];
      const auto ecn = static_cast<uint8_t>(static_cast<unsigned>(oldTos) & 0x03U);
      if (ecn == 0x00U)
        return false;
      if (ecn == 0x03U)
        return true;

      const auto newTos = static_cast<uint8_t>((static_cast<unsigned>(oldTos) & 0xFCU) | 0x03U);
      // RFC 1624 Eq. 3 incremental IPv4 header checksum update for the first 16-bit header word
      // [byte0, tos] in network byte order.
      ip_header hdr = read_v4_header(*this);
      const uint32_t oldWord =
          (static_cast<uint32_t>(_buf[0]) << 8U) | static_cast<uint32_t>(oldTos);
      const uint32_t newWord =
          (static_cast<uint32_t>(_buf[0]) << 8U) | static_cast<uint32_t>(newTos);
      uint32_t sum = (static_cast<uint32_t>(~ntohs(hdr.check)) & 0xFFFFU)
          + (static_cast<uint32_t>(~oldWord) & 0xFFFFU) + newWord;
      sum = (sum & 0xFFFFU) + (sum >> 16U);
      sum = (sum & 0xFFFFU) + (sum >> 16U);
      hdr.tos = newTos;
      hdr.check = htons(static_cast<uint16_t>(~sum & 0xFFFFU));
      write_v4_header(*this, hdr);
      return true;
    }
    if (IsV6())
    {
      const auto ecn = static_cast<uint8_t>((static_cast<unsigned>(_buf[1]) >> 4U) & 0x03U);
      if (ecn == 0x00U)
        return false;
      if (ecn == 0x03U)
        return true;
      _buf[1] = static_cast<byte_t>((static_cast<unsigned>(_buf[1]) & 0xCFU) | 0x30U);
      return true;
    }
    return false;
  }

  bool
  IPPacket::ApplyTunnelECN(bool ce_marked) noexcept
  {
    if (not ce_marked)
      return true;
    return MarkECNCE();
  }

  bool
  IsSmallTCPControlPacket(std::span<const byte_t> pkt) noexcept
  {
    constexpr size_t MaxSmallTCPControlSize = 128;
    constexpr size_t MinTCPHeaderSize = 20;
    constexpr auto TCPProto = static_cast<uint8_t>(IPProtocol::TCP);
    constexpr uint8_t TCPControlMask = 0x17U;  // FIN(0x01) | SYN(0x02) | RST(0x04) | ACK(0x10)

    if (pkt.size() < sizeof(ip_header) + MinTCPHeaderSize || pkt.size() > MaxSmallTCPControlSize)
      return false;

    const auto version = static_cast<uint8_t>(static_cast<unsigned>(pkt[0]) >> 4U);
    size_t l4Offset = 0;
    size_t l4Len = 0;

    if (version == 4U)
    {
      const size_t ihl = static_cast<size_t>(static_cast<unsigned>(pkt[0]) & 0x0fU) * 4U;
      if (ihl < sizeof(ip_header) || ihl + MinTCPHeaderSize > pkt.size())
        return false;
      const size_t totLen = (static_cast<size_t>(pkt[2]) << 8U) | static_cast<size_t>(pkt[3]);
      if (totLen < ihl + MinTCPHeaderSize || totLen > pkt.size())
        return false;
      const auto fragField = static_cast<uint16_t>(
          (static_cast<unsigned>(pkt[6]) & 0x3fU) << 8U | static_cast<unsigned>(pkt[7]));
      if (fragField != 0U)
        return false;
      if (pkt[9] != TCPProto)
        return false;
      l4Offset = ihl;
      l4Len = totLen - ihl;
    }
    else if (version == 6U)
    {
      if (pkt.size() < sizeof(ipv6_header) + MinTCPHeaderSize)
        return false;
      const size_t payloadLen = (static_cast<size_t>(pkt[4]) << 8U) | static_cast<size_t>(pkt[5]);
      if (payloadLen < MinTCPHeaderSize || sizeof(ipv6_header) + payloadLen > pkt.size())
        return false;
      if (pkt[6] != TCPProto)
        return false;
      l4Offset = sizeof(ipv6_header);
      l4Len = payloadLen;
    }
    else
    {
      return false;
    }

    const size_t tcpHdrLen =
        static_cast<size_t>(static_cast<unsigned>(pkt[l4Offset + 12]) >> 4U) * 4U;
    if (tcpHdrLen < MinTCPHeaderSize || tcpHdrLen > l4Len)
      return false;
    if (l4Len != tcpHdrLen)
      return false;
    return (static_cast<unsigned>(pkt[l4Offset + 13]) & TCPControlMask) != 0U;
  }

}  // namespace llarp::net
