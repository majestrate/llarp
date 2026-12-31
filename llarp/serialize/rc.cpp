#include <llarp/serialize.hpp>

#include <llarp/bootstrap.hpp>
#include <llarp/constants/proto.hpp>
#include <llarp/dns/srv_data.hpp>
#include <llarp/net/address_info.hpp>
#include <llarp/router_contact.hpp>
#include <llarp/wire_type_helper.hpp>
#include <llarp/router_version.hpp>

#include <algorithm>
#include <array>
#include <arpa/inet.h>
#include <limits>
#include <stdexcept>

namespace llarp::serialize
{
  void
  BEncode::encode(bt_dict_producer& out, const AddressInfo& addr)
  {
    std::array<char, INET6_ADDRSTRLEN + 1> ipbuff{};
    const auto* ipstr = inet_ntop(
        AF_INET6, reinterpret_cast<const uint8_t*>(&addr.ip.n), ipbuff.data(), ipbuff.size());
    if (not ipstr)
      throw std::invalid_argument{"invalid address info ip"};

    out.append("c", addr.rank);
    out.append("d", addr.dialect);
    out.append("e", addr.pubkey);
    out.append("i", std::string_view{ipstr});
    out.append("p", addr.port);
    out.append("v", llarp::constants::proto_version);
  }

  void
  BEncode::decode(bt_dict_consumer& in, AddressInfo& addr)
  {
    if (in.skip_until("c"))
    {
      const auto rank = in.consume_integer<uint64_t>();
      if (rank > std::numeric_limits<uint16_t>::max() or rank == 0)
        throw bt_deserialize_invalid{"invalid address info rank"};
      addr.rank = static_cast<uint16_t>(rank);
    }
    if (in.skip_until("d"))
      addr.dialect = in.consume_string();
    if (in.skip_until("e"))
      load_fixed(addr.pubkey, in.consume_bytespan());
    if (in.skip_until("i"))
    {
      const auto ipstr = in.consume_string();
      if (inet_pton(AF_INET6, ipstr.c_str(), reinterpret_cast<uint8_t*>(&addr.ip.n)) != 1)
        throw bt_deserialize_invalid{"invalid address info ip"};
    }
    if (in.skip_until("p"))
    {
      const auto port = in.consume_integer<uint64_t>();
      if (port > std::numeric_limits<uint16_t>::max() or port == 0)
        throw bt_deserialize_invalid{"invalid address info port"};
      addr.port = static_cast<uint16_t>(port);
    }
    if (in.skip_until("v") and in.consume_integer<uint64_t>() != llarp::constants::proto_version)
      throw bt_deserialize_invalid{"unsupported address info version"};
  }

  void
  BEncode::encode(bt_list_producer& out, const RouterVersion& version)
  {
    if (version.IsEmpty())
      return;
    out.append(version.m_ProtoVersion);
    for (const auto i : version.m_Version)
      out.append(i);
  }

  void
  BEncode::decode(bt_list_consumer& in, RouterVersion& version)
  {
    version.Clear();
    if (in.is_finished())
      return;
    version.m_ProtoVersion = in.consume_integer<int64_t>();
    size_t idx = 0;
    while (not in.is_finished())
    {
      if (idx >= version.m_Version.size())
        throw bt_deserialize_invalid{"router version list too long"};
      version.m_Version[idx++] = in.consume_integer<uint16_t>();
    }
    if (idx != version.m_Version.size())
      throw bt_deserialize_invalid{"router version list too short"};
  }

  void
  BEncode::encode(std::span<byte_t>& buf, const RouterContact& rc)
  {
    if (rc.version == 0)
    {
      bt_dict_producer out{reinterpret_cast<char*>(buf.data()), buf.size()};
      encode(out, rc);
      buf = buf.subspan(out.view().size());
    }
    else if (rc.version == 1)
    {
      bt_list_producer out{reinterpret_cast<char*>(buf.data()), buf.size()};
      encode(out, rc);
      buf = buf.subspan(out.view().size());
    }
    else
      throw std::invalid_argument{"unsupported version"};
  }

  void
  BEncode::decode(std::span<const byte_t>& buf, RouterContact& rc)
  {
    if (buf.empty())
      throw bt_deserialize_invalid{"empty buffer"};
    if (buf.front() == 'd')
    {
      bt_dict_consumer in{buf};
      decode(in, rc);
      in.consume_end();
      buf = buf.subspan(in.consumed_bytes());
    }
    else if (buf.front() == 'l')
    {
      bt_list_consumer in{buf};
      decode(in, rc);
      in.consume_end();
      buf = buf.subspan(in.consumed_bytes());
    }
    else
      throw bt_deserialize_invalid{"expected dict or list"};
  }

  void
  BEncode::encode(bt_dict_producer& out, const RouterContact& rc)
  {
    {
      auto addrs = out.append_list("a");
      for (const auto& addr : rc.addrs)
      {
        auto nested = addrs.append_dict();
        encode(nested, addr);
      }
    }

    {
      auto term = std::ranges::find(rc.netID, '\0');
      out.append(
          "i",
          std::span<const byte_t>{
              rc.netID.data(), static_cast<size_t>(std::distance(rc.netID.begin(), term))});
    }

    out.append("k", rc.pubkey);

    const auto nick = WireTypeHelpers::Nick(rc);
    if (not nick.empty())
      out.append("n", nick);

    out.append("p", rc.enckey);

    if (rc.routerVersion)
    {
      auto nested = out.append_list("r");
      encode(nested, *rc.routerVersion);
    }

    if (rc.version > 0)
    {
      auto srvs = out.append_list("s");
      for (const auto& srv : rc.srvRecords)
      {
        auto nested = srvs.append_list();
        encode(nested, srv);
      }
    }

    out.append("u", rc.last_updated.count());
    out.append("v", rc.version);

    if (RouterContact::serializeExit)
      out.append_list("x");

    if (rc.version == 0)
      out.append("z", rc.signature);
  }

  void
  BEncode::decode(bt_dict_consumer& in, RouterContact& rc)
  {
    WireTypeHelpers::Clear(rc);
    if (in.skip_until("a"))
    {
      auto list = in.consume_list_consumer();
      while (not list.is_finished())
      {
        auto nested = list.consume_dict_consumer();
        decode(nested, rc.addrs.emplace_back());
      }
    }
    if (in.skip_until("i"))
    {
      WireTypeHelpers::Fill(rc.netID, 0);
      auto bytes = in.consume_bytespan();
      if (bytes.size() > rc.netID.size())
        throw bt_deserialize_invalid{"netid too long"};
      std::ranges::copy(bytes, rc.netID.begin());
    }
    if (in.skip_until("k"))
      load_fixed(rc.pubkey, in.consume_bytespan());
    if (in.skip_until("n"))
    {
      auto bytes = in.consume_bytespan();
      if (bytes.size() > rc.nickname.size())
        throw bt_deserialize_invalid{"nickname too long"};
      rc.nickname.fill(0);
      std::ranges::copy(bytes, rc.nickname.begin());
    }
    if (in.skip_until("p"))
      load_fixed(rc.enckey, in.consume_bytespan());
    if (in.skip_until("r"))
    {
      auto nested = in.consume_list_consumer();
      RouterVersion version;
      decode(nested, version);
      rc.routerVersion = version;
    }
    if (in.skip_until("s"))
    {
      auto list = in.consume_list_consumer();
      while (not list.is_finished())
      {
        auto nested = list.consume_list_consumer();
        decode(nested, rc.srvRecords.emplace_back());
      }
    }
    if (in.skip_until("u"))
      rc.last_updated = llarp_time_t{in.consume_integer<uint64_t>()};
    if (in.skip_until("v"))
      rc.version = in.consume_integer<uint64_t>();
    if (in.skip_until("x") and RouterContact::serializeExit)
      in.consume_list_data();
    if (in.skip_until("z"))
      load_fixed(rc.signature, in.consume_bytespan());
  }

  void
  BEncode::encode(bt_list_producer& out, const RouterContact& rc)
  {
    if (rc.version != 1)
      throw std::invalid_argument{"router contact list encoding requires version 1"};
    out.append(1);
    out.append(std::span<const byte_t>{rc.signature});
    out.append_encoded(rc.signed_bt_dict);
  }

  void
  BEncode::decode(bt_list_consumer& in, RouterContact& rc)
  {
    const auto outer_version = in.consume_integer<uint64_t>();
    if (outer_version != 1)
      throw bt_deserialize_invalid{"unknown router contact version"};

    Signature sig{};
    load_fixed(sig, in.consume_bytespan());
    const auto signed_dict_span = in.consume_dict_data();
    std::string signed_dict{
        reinterpret_cast<const char*>(signed_dict_span.data()), signed_dict_span.size()};
    if (not in.is_finished())
      throw bt_deserialize_invalid{"router contact list too long"};

    bt_dict_consumer inner{to_const_span(signed_dict)};
    decode(inner, rc);
    if (rc.version != 1)
      throw bt_deserialize_invalid{"router contact version mismatch"};
    rc.signature = sig;
    rc.signed_bt_dict = std::move(signed_dict);
  }

  void
  BEncode::encode(bt_list_producer& out, const BootstrapList& list)
  {
    for (const auto& rc : list)
    {
      if (rc.version == 0)
      {
        auto nested = out.append_dict();
        encode(nested, rc);
      }
      else if (rc.version == 1)
      {
        auto nested = out.append_list();
        encode(nested, rc);
      }
      else
        throw std::invalid_argument{"unsupported rc version"};
    }
  }

  void
  BEncode::decode(bt_list_consumer& in, BootstrapList& list)
  {
    WireTypeHelpers::Clear(list);
    while (not in.is_finished())
    {
      RouterContact rc;
      if (in.is_dict())
      {
        auto nested = in.consume_dict_consumer();
        decode(nested, rc);
      }
      else if (in.is_list())
      {
        auto nested = in.consume_list_consumer();
        decode(nested, rc);
      }
      else
        throw bt_deserialize_invalid{"router contact is not a dict or list"};
      list.emplace(std::move(rc));
    }
  }
}  // namespace llarp::serialize
