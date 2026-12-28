#include <llarp/util/alloc.h>
#include <llarp/dns/rr.hpp>
#include <llarp/dns/dns.hpp>
#include <llarp/util/formattable.hpp>
#include <llarp/util/mem.hpp>
#include <llarp/util/logging.hpp>

namespace llarp::dns
{
  static auto logcat = log::Cat("dns");

  ResourceRecord::ResourceRecord(const ResourceRecord& other)
      : rr_name(other.rr_name)
      , rr_type(other.rr_type)
      , rr_class(other.rr_class)
      , ttl(other.ttl)
      , rData(other.rData)
  {}

  ResourceRecord::ResourceRecord(ResourceRecord&& other)
      : rr_name(std::move(other.rr_name))
      , rr_type(std::move(other.rr_type))
      , rr_class(std::move(other.rr_class))
      , ttl(std::move(other.ttl))
      , rData(std::move(other.rData))
  {}

  ResourceRecord::ResourceRecord(std::string name, RRType_t type, RR_RData_t data)
      : rr_name{std::move(name)}, rr_type{type}, rr_class{qClassIN}, ttl{1}, rData{std::move(data)}
  {}

  bool
  ResourceRecord::Encode(std::span<byte_t>& buf) const
  {
    if (not EncodeNameTo(buf, rr_name))
      return false;
    if (!llarp::span_put_uint16(buf, rr_type))
    {
      return false;
    }
    if (!llarp::span_put_uint16(buf, rr_class))
    {
      return false;
    }
    if (!llarp::span_put_uint32(buf, ttl))
    {
      return false;
    }
    if (!EncodeRData(buf, rData))
    {
      return false;
    }
    return true;
  }

  bool
  ResourceRecord::Decode(std::span<byte_t>& buf)
  {
    if (buf.empty())
      return false;

    const auto lead = static_cast<unsigned>(buf.front());
    if ((lead & 0xC0U) == 0xC0U)
    {
      // Compression pointer: consume the two-byte offset. Full pointer chasing
      // needs the original packet; leave rr_name empty rather than skipping
      // uncompressed names as if they were always pointers.
      if (buf.size() < 2)
        return false;
      rr_name.clear();
      buf = buf.subspan(2);
    }
    else if ((lead & 0xC0U) != 0)
    {
      log::debug(logcat, "invalid rr name label bits");
      return false;
    }
    else if (auto name = DecodeName(buf))
    {
      rr_name = std::move(*name);
    }
    else
    {
      log::debug(logcat, "failed to decode rr name");
      return false;
    }

    if (!llarp::span_read_uint16(buf, rr_type))
    {
      log::debug(logcat, "failed to decode rr type");
      return false;
    }
    if (!llarp::span_read_uint16(buf, rr_class))
    {
      log::debug(logcat, "failed to decode rr class");
      return false;
    }
    if (!llarp::span_read_uint32(buf, ttl))
    {
      log::debug(logcat, "failed to decode ttl");
      return false;
    }
    if (!DecodeRData(buf, rData))
    {
      log::debug(logcat, "failed to decode rr rdata {}", *this);
      return false;
    }
    return true;
  }

  std::string
  ResourceRecord::ToString() const
  {
    return fmt::format(
        "[RR name={} type={} class={} ttl={} rdata-size={}]",
        rr_name,
        rr_type,
        rr_class,
        ttl,
        rData.size());
  }

  bool
  ResourceRecord::HasCNameForTLD(const std::string& tld) const
  {
    if (rr_type != qTypeCNAME)
      return false;
    std::vector<byte_t> raw{rData.begin(), rData.end()};
    std::span<byte_t> buf{raw};
    if (auto name = DecodeName(buf))
    {
      if (name->size() <= tld.size())
        return false;
      return name->find(tld) != std::string::npos
          and name->rfind(tld) == (name->size() - tld.size()) - 1;
    }
    return false;
  }

}  // namespace llarp::dns
