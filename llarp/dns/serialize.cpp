#include <llarp/util/alloc.h>
#include "serialize.hpp"
#include <llarp/net/net_int.hpp>

namespace llarp
{
  namespace dns
  {
    Serialize::~Serialize() = default;

    bool
    EncodeRData(std::span<byte_t>& buf, const std::vector<byte_t>& v)
    {
      if (v.size() > 65536)
        return false;
      uint16_t len = v.size();
      if (!llarp::span_put_uint16(buf, len))
        return false;
      if (buf.size() < len)
        return false;
      memcpy(buf.data(), v.data(), len);
      buf = buf.subspan(len);
      return true;
    }

    bool
    DecodeRData(std::span<byte_t>& buf, std::vector<byte_t>& v)
    {
      uint16_t len;
      if (!llarp::span_read_uint16(buf, len))
        return false;
      size_t left = buf.size();
      if (left < len)
        return false;
      v.resize(size_t(len));
      if (len)
      {
        memcpy(v.data(), buf.data(), len);
        buf = buf.subspan(len);
      }
      return true;
    }

  }  // namespace dns
}  // namespace llarp
