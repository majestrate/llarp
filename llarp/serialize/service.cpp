#include <llarp/serialize.hpp>

#include <llarp/constants/proto.hpp>
#include <llarp/encoding/bt_serialize.hpp>
#include <llarp/service/identity.hpp>
#include <llarp/service/info.hpp>
#include <llarp/service/intro.hpp>
#include <llarp/service/intro_set.hpp>
#include <llarp/service/protocol.hpp>
#include <llarp/wire_type_helper.hpp>
#include <llarp/util/mem.hpp>

#include <algorithm>
#include <stdexcept>

namespace llarp::serialize
{
  void
  BEncode::encode(bt_dict_producer& out, const service::Introduction& intro)
  {
    out.append("k", intro.router);
    if (intro.latency > 0s)
      out.append("l", intro.latency.count());
    out.append("p", intro.pathID);
    out.append("v", intro.version);
    out.append("x", intro.expiresAt.count());
  }

  void
  BEncode::decode(bt_dict_consumer& in, service::Introduction& intro)
  {
    if (in.skip_until("k"))
      load_fixed(intro.router, in.consume_bytespan());
    if (in.skip_until("l"))
      intro.latency = llarp_time_t{in.consume_integer<uint64_t>()};
    if (in.skip_until("p"))
      load_fixed(intro.pathID, in.consume_bytespan());
    if (in.skip_until("v"))
      intro.version = in.consume_integer<uint64_t>();
    if (in.skip_until("x"))
      intro.expiresAt = llarp_time_t{in.consume_integer<uint64_t>()};
  }

  void
  BEncode::encode(bt_dict_producer& out, const service::ServiceInfo& info)
  {
    out.append("e", info.enckey);
    out.append("s", info.signkey);
    out.append("v", llarp::constants::proto_version);
    if (not IsZero(info.vanity))
      out.append("x", info.vanity);
  }

  void
  BEncode::decode(bt_dict_consumer& in, service::ServiceInfo& info)
  {
    if (in.skip_until("e"))
      load_fixed(info.enckey, in.consume_bytespan());
    if (in.skip_until("s"))
      load_fixed(info.signkey, in.consume_bytespan());
    if (in.skip_until("v"))
      info.version = in.consume_integer<uint64_t>();
    if (in.skip_until("x"))
      load_fixed(info.vanity, in.consume_bytespan());
    info.UpdateAddr();
  }

  void
  BEncode::encode(bt_dict_producer& out, const service::Identity& ident)
  {
    out.append("s", ident.signkey);
    out.append("v", ident.version);
  }

  void
  BEncode::decode(bt_dict_consumer& in, service::Identity& ident)
  {
    if (in.skip_until("s"))
      load_fixed(ident.signkey, in.consume_bytespan());
    if (in.skip_until("v"))
      ident.version = in.consume_integer<uint64_t>();
  }

  void
  BEncode::encode(bt_list_producer& out, const service::Capability& capability)
  {
    out.append(CapabilityToString(capability));
  }

  void
  BEncode::decode(bt_list_consumer& in, service::Capability& capability)
  {
    const auto str = in.consume_string();
    const auto maybe = service::MaybeStringToCapability(str);
    if (not maybe)
      throw bt_deserialize_invalid{fmt::format("unknown service capability: {}", str)};
    capability = *maybe;
  }

  void
  BEncode::encode(bt_dict_producer& out, const service::IntroSet& intro)
  {
    {
      auto nested = out.append_dict("a");
      encode(nested, intro.addressKeys);
    }
    if (not intro.capabilities.empty())
    {
      auto list = out.append_list("c");
      for (const auto& capability : intro.capabilities)
        encode(list, capability);
    }

    if (intro.exitTrafficPolicy)
    {
      auto nested = out.append_dict("e");
      encode(nested, *intro.exitTrafficPolicy);
    }
    {
      auto list = out.append_list("i");
      for (const auto& item : intro.intros)
      {
        auto nested = list.append_dict();
        encode(nested, item);
      }
    }
    out.append("k", intro.sntrupKey);
    if (not intro.topic.ToString().empty())
      out.append("n", intro.topic);
    if (not intro.supportedProtocols.empty())
    {
      auto list = out.append_list("p");
      for (const auto proto : intro.supportedProtocols)
        list.append(static_cast<uint64_t>(proto));
    }
    if (not intro.ownedRanges.empty())
    {
      auto list = out.append_list("r");
      for (const auto& range : intro.ownedRanges)
        list.append(range.ToString());
    }
    if (not intro.SRVs.empty())
      out.append_encoded("s", llarp::bt_serialize(intro.SRVs));
    out.append("t", intro.timestampSignedAt.count());
    out.append("v", intro.version);
    out.append("z", intro.signature);
  }

  void
  BEncode::decode(bt_dict_consumer& in, service::IntroSet& intro)
  {
    intro.exitTrafficPolicy = std::nullopt;
    intro.capabilities.clear();
    intro.intros.clear();
    intro.supportedProtocols.clear();
    intro.ownedRanges.clear();
    intro.SRVs.clear();
    if (in.skip_until("a"))
    {
      auto nested = in.consume_dict_consumer();
      decode(nested, intro.addressKeys);
    }
    if (in.skip_until("c"))
    {
      auto list = in.consume_list_consumer();
      while (not list.is_finished())
      {
        if (auto cap = service::MaybeStringToCapability(list.consume_string()))
          intro.capabilities.push_back(*cap);
      }
    }
    if (in.skip_until("e"))
    {
      net::TrafficPolicy policy;
      auto nested = in.consume_dict_consumer();
      decode(nested, policy);
      intro.exitTrafficPolicy = policy;
    }
    if (in.skip_until("i"))
    {
      auto list = in.consume_list_consumer();
      while (not list.is_finished())
      {
        auto nested = list.consume_dict_consumer();
        decode(nested, intro.intros.emplace_back());
      }
    }
    if (in.skip_until("k"))
      load_fixed(intro.sntrupKey, in.consume_bytespan());
    if (in.skip_until("n"))
      load_fixed(intro.topic, in.consume_bytespan());
    if (in.skip_until("p"))
    {
      auto list = in.consume_list_consumer();
      while (not list.is_finished())
        intro.supportedProtocols.emplace_back(
            static_cast<service::ProtocolType>(list.consume_integer<uint64_t>()));
    }
    if (in.skip_until("r"))
    {
      auto list = in.consume_list_consumer();
      while (not list.is_finished())
      {
        IPRange range;
        if (not range.FromString(list.consume_string()))
          throw bt_deserialize_invalid{"invalid introset ip range"};
        intro.ownedRanges.emplace(std::move(range));
      }
    }
    if (in.skip_until("s"))
    {
      auto list = in.consume_list_consumer();
      while (not list.is_finished())
      {
        auto nested = list.consume_list_consumer();
        dns::SRVData srv;
        decode(nested, srv);
        if (not nested.is_finished())
          throw bt_deserialize_invalid{"unexpected trailing data in introset srv record"};
        intro.SRVs.emplace_back(srv.toTuple());
      }
    }
    if (in.skip_until("t"))
      intro.timestampSignedAt = llarp_time_t{in.consume_integer<uint64_t>()};
    if (in.skip_until("v"))
      intro.version = in.consume_integer<uint64_t>();
    if (in.skip_until("z"))
      load_fixed(intro.signature, in.consume_bytespan());
  }

  void
  BEncode::encode(bt_dict_producer& out, const service::ProtocolMessage& msg)
  {
    out.append("a", static_cast<uint64_t>(msg.proto));
    if (not msg.payload.empty())
      out.append("d", std::span<const byte_t>{msg.payload.data(), msg.payload.size()});
    {
      auto nested = out.append_dict("i");
      encode(nested, msg.introReply);
    }
    out.append("n", msg.seqno);
    {
      auto nested = out.append_dict("s");
      encode(nested, msg.sender);
    }
    if (not msg.tag.IsZero())
      out.append("t", msg.tag);
    out.append("v", msg.version);
  }

  void
  BEncode::decode(bt_dict_consumer& in, service::ProtocolMessage& msg)
  {
    if (in.skip_until("a"))
      msg.proto = static_cast<service::ProtocolType>(in.consume_integer<uint64_t>());
    if (in.skip_until("d"))
    {
      auto bytes = in.consume_bytespan();
      WireTypeHelpers::PutBuffer(msg, bytes);
    }
    if (in.skip_until("i"))
    {
      auto nested = in.consume_dict_consumer();
      decode(nested, msg.introReply);
    }
    if (in.skip_until("n"))
      msg.seqno = in.consume_integer<uint64_t>();
    if (in.skip_until("s"))
    {
      auto nested = in.consume_dict_consumer();
      decode(nested, msg.sender);
    }
    if (in.skip_until("t"))
      load_fixed(msg.tag, in.consume_bytespan());
    if (in.skip_until("v"))
      msg.version = in.consume_integer<uint64_t>();
  }

}  // namespace llarp::serialize
