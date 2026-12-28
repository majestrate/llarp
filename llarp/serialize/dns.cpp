#include <llarp/serialize.hpp>

#include <llarp/dns/srv_data.hpp>

namespace llarp::serialize
{
  void
  BEncode::encode(bt_list_producer& out, const dns::SRVData& srv)
  {
    out.append(srv.service_proto);
    out.append(srv.priority);
    out.append(srv.weight);
    out.append(srv.port);
    out.append(srv.target);
  }

  void
  BEncode::decode(bt_list_consumer& in, dns::SRVData& srv)
  {
    srv.service_proto = in.consume_string();
    srv.priority = in.consume_integer<uint16_t>();
    srv.weight = in.consume_integer<uint16_t>();
    srv.port = in.consume_integer<uint16_t>();
    srv.target = in.consume_string();
    if (not srv.IsValid())
      throw bt_deserialize_invalid{"invalid SRV record"};
  }
}  // namespace llarp::serialize
