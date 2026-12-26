#include <llarp/serialize.hpp>

#include <llarp/constants/proto.hpp>
#include <llarp/encoding/bt_serialize.hpp>
#include <llarp/exit/policy.hpp>
#include <llarp/net/exit_info.hpp>
#include <llarp/net/ip_range.hpp>
#include <llarp/net/traffic_policy.hpp>
#include <llarp/profiling.hpp>
#include <llarp/router_id.hpp>

#include <algorithm>
#include <ranges>
#include <arpa/inet.h>
#include <limits>
#include <stdexcept>
#include <string>
#include <vector>

namespace llarp::serialize
{
  void
  BEncode::encode(bt_list_producer& out, const net::ProtocolInfo& info)
  {
    out.append(static_cast<std::underlying_type_t<net::IPProtocol>>(info.protocol));
    if (info.port)
      out.append(net::ToHost(*info.port).h);
  }

  void
  BEncode::decode(bt_list_consumer& in, net::ProtocolInfo& info)
  {
    info.port = std::nullopt;
    if (in.is_finished())
      throw bt_deserialize_invalid{"empty protocol info"};
    const auto proto = in.consume_integer<uint64_t>();
    if (proto > 255)
      throw bt_deserialize_invalid{"invalid protocol"};
    info.protocol = static_cast<net::IPProtocol>(proto);
    if (not in.is_finished())
    {
      const auto port = in.consume_integer<uint64_t>();
      if (port > std::numeric_limits<uint16_t>::max())
        throw bt_deserialize_invalid{"invalid protocol port"};
      info.port = net::ToNet(huint16_t{static_cast<uint16_t>(port)});
    }
  }

  void
  BEncode::encode(bt_dict_producer& out, const net::TrafficPolicy& policy)
  {
    {
      auto list = out.append_list("p");
      for (const auto& item : policy.protocols)
      {
        auto nested = list.append_list();
        encode(nested, item);
      }
    }
    {
      auto list = out.append_list("r");
      for (const auto& item : policy.ranges)
        list.append(item.ToString());
    }
  }

  void
  BEncode::decode(bt_dict_consumer& in, net::TrafficPolicy& policy)
  {
    policy.protocols.clear();
    policy.ranges.clear();
    if (in.skip_until("p"))
    {
      auto list = in.consume_list_consumer();
      while (not list.is_finished())
      {
        auto nested = list.consume_list_consumer();
        net::ProtocolInfo info;
        decode(nested, info);
        policy.protocols.emplace(std::move(info));
      }
    }
    if (in.skip_until("r"))
    {
      auto list = in.consume_list_consumer();
      while (not list.is_finished())
      {
        IPRange range;
        if (not range.FromString(list.consume_string()))
          throw bt_deserialize_invalid{"invalid traffic policy range"};
        policy.ranges.emplace(std::move(range));
      }
    }
  }

  void
  BEncode::encode(bt_dict_producer& out, const ExitInfo& info)
  {
    std::array<char, INET6_ADDRSTRLEN + 1> tmp{};
    if (not inet_ntop(AF_INET6, &info.ipAddress.s6_addr[0], tmp.data(), tmp.size()))
      throw std::invalid_argument{"invalid exit info address"};
    out.append("a", std::string_view{tmp.data()});
    if (not inet_ntop(AF_INET6, &info.netmask.s6_addr[0], tmp.data(), tmp.size()))
      throw std::invalid_argument{"invalid exit info netmask"};
    out.append("b", std::string_view{tmp.data()});
    out.append_span("k", info.pubkey);
    out.append("v", info.version);
  }

  void
  BEncode::decode(bt_dict_consumer& in, ExitInfo& info)
  {
    if (in.skip_until("a"))
    {
      const auto ipstr = in.consume_string();
      if (inet_pton(AF_INET6, ipstr.c_str(), &info.ipAddress.s6_addr[0]) != 1)
        throw bt_deserialize_invalid{"invalid exit info address"};
    }
    if (in.skip_until("b"))
    {
      const auto ipstr = in.consume_string();
      if (inet_pton(AF_INET6, ipstr.c_str(), &info.netmask.s6_addr[0]) != 1)
        throw bt_deserialize_invalid{"invalid exit info netmask"};
    }
    if (in.skip_until("k"))
      load_fixed(info.pubkey, in.consume_bytespan());
    if (in.skip_until("v"))
      info.version = in.consume_integer<uint64_t>();
  }

  void
  BEncode::encode(bt_dict_producer& out, const exit::Policy& policy)
  {
    out.append("a", policy.proto);
    out.append("b", policy.port);
    out.append("d", policy.drop);
    out.append("v", policy.version);
  }

  void
  BEncode::decode(bt_dict_consumer& in, exit::Policy& policy)
  {
    if (in.skip_until("a"))
      policy.proto = in.consume_integer<uint64_t>();
    if (in.skip_until("b"))
      policy.port = in.consume_integer<uint64_t>();
    if (in.skip_until("d"))
      policy.drop = in.consume_integer<uint64_t>();
    if (in.skip_until("v"))
      policy.version = in.consume_integer<uint64_t>();
  }

  void
  BEncode::encode(bt_dict_producer& out, const RouterProfile& profile)
  {
    out.append("d", profile.lastDecay.count());
    out.append("g", profile.connectGoodCount);
    out.append("p", profile.pathSuccessCount);
    out.append("q", profile.pathTimeoutCount);
    out.append("s", profile.pathFailCount);
    out.append("t", profile.connectTimeoutCount);
    out.append("u", profile.lastUpdated.count());
    out.append("v", profile.version);
  }

  void
  BEncode::decode(bt_dict_consumer& in, RouterProfile& profile)
  {
    if (in.skip_until("d"))
      profile.lastDecay = llarp_time_t{in.consume_integer<uint64_t>()};
    if (in.skip_until("g"))
      profile.connectGoodCount = in.consume_integer<uint64_t>();
    if (in.skip_until("p"))
      profile.pathSuccessCount = in.consume_integer<uint64_t>();
    if (in.skip_until("q"))
      profile.pathTimeoutCount = in.consume_integer<uint64_t>();
    if (in.skip_until("s"))
      profile.pathFailCount = in.consume_integer<uint64_t>();
    if (in.skip_until("t"))
      profile.connectTimeoutCount = in.consume_integer<uint64_t>();
    if (in.skip_until("u"))
      profile.lastUpdated = llarp_time_t{in.consume_integer<uint64_t>()};
    if (in.skip_until("v"))
      profile.version = in.consume_integer<uint64_t>();
  }

  void
  BEncode::encode(bt_dict_producer& out, const Profiling& profiling)
  {
    std::vector<std::string> keys;
    keys.reserve(profiling.m_Profiles.size() + 1);
    for (const auto& [id, profile] : profiling.m_Profiles)
      keys.emplace_back(id.ToView());
    keys.emplace_back("pairs");
    std::ranges::sort(keys);
    for (const auto& key : keys)
    {
      if (key == "pairs")
      {
        auto pairs = out.append_list("pairs");
        for (const auto& [pairKey, profile] : profiling.m_Pairs)
        {
          auto nested = pairs.append_dict();
          nested.append("d", profile.lastDecay.count());
          nested.append_span("f", pairKey.from);
          nested.append("p", profile.successCount);
          nested.append("q", profile.timeoutCount);
          nested.append("s", profile.failCount);
          nested.append_span("t", pairKey.to);
          nested.append("u", profile.lastUpdated.count());
        }
        continue;
      }
      const RouterID id{reinterpret_cast<const byte_t*>(key.data())};
      auto nested = out.append_dict(key);
      encode(nested, profiling.m_Profiles.at(id));
    }
  }

  void
  BEncode::decode(bt_dict_consumer& in, Profiling& profiling)
  {
    profiling.m_Profiles.clear();
    profiling.m_Pairs.clear();
    while (in)
    {
      const auto key = in.key();
      if (key == "pairs")
      {
        auto list = in.next_list_consumer().second;
        while (not list.is_finished())
        {
          auto nested = list.consume_dict_consumer();
          PairKey pairKey;
          PairProfile profile;
          if (nested.skip_until("d"))
            profile.lastDecay = llarp_time_t{nested.consume_integer<uint64_t>()};
          if (nested.skip_until("f"))
            load_fixed(pairKey.from, nested.consume_bytespan());
          if (nested.skip_until("p"))
            profile.successCount = nested.consume_integer<uint64_t>();
          if (nested.skip_until("q"))
            profile.timeoutCount = nested.consume_integer<uint64_t>();
          if (nested.skip_until("s"))
            profile.failCount = nested.consume_integer<uint64_t>();
          if (nested.skip_until("t"))
            load_fixed(pairKey.to, nested.consume_bytespan());
          if (nested.skip_until("u"))
            profile.lastUpdated = llarp_time_t{nested.consume_integer<uint64_t>()};
          profiling.m_Pairs.emplace(pairKey, profile);
        }
        continue;
      }
      if (key.size() != RouterID::SIZE)
        throw bt_deserialize_invalid{"invalid RouterID"};
      auto [rid, subdict] = in.next_dict_consumer();
      RouterProfile profile;
      decode(subdict, profile);
      profiling.m_Profiles.emplace(reinterpret_cast<const byte_t*>(rid.data()), profile);
    }
  }
}  // namespace llarp::serialize
