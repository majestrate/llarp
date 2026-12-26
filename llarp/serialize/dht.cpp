#include <llarp/serialize.hpp>

#include <llarp/constants/proto.hpp>
#include <llarp/dht/message.hpp>
#include <llarp/dht/messages/findhopstats.hpp>
#include <llarp/dht/messages/findintro.hpp>
#include <llarp/dht/messages/findname.hpp>
#include <llarp/dht/messages/findrouter.hpp>
#include <llarp/dht/messages/gothopstats.hpp>
#include <llarp/dht/messages/gotintro.hpp>
#include <llarp/dht/messages/gotname.hpp>
#include <llarp/dht/messages/gotrouter.hpp>
#include <llarp/dht/messages/pubintro.hpp>
#include <llarp/profiling.hpp>
#include <llarp/service/intro_set.hpp>

#include <memory>
#include <stdexcept>

namespace llarp::serialize
{
  void
  BEncode::encode(bt_dict_producer& out, const service::EncryptedIntroSet& intro)
  {
    out.append_span("d", intro.derivedSigningKey);
    out.append_span("n", intro.nounce);
    out.append("s", intro.signedAt.count());
    out.append_span("x", intro.introsetPayload);
    out.append_span("z", intro.sig);
  }

  void
  BEncode::decode(bt_dict_consumer& in, service::EncryptedIntroSet& intro)
  {
    if (in.skip_until("d"))
      load_fixed(intro.derivedSigningKey, in.consume_bytespan());
    if (in.skip_until("n"))
      load_fixed(intro.nounce, in.consume_bytespan());
    if (in.skip_until("s"))
      intro.signedAt = llarp_time_t{in.consume_integer<uint64_t>()};
    if (in.skip_until("x"))
    {
      auto bytes = in.consume_bytespan();
      if (bytes.size() > service::MAX_INTROSET_SIZE)
        throw bt_deserialize_invalid{"introset payload too large"};
      intro.introsetPayload.assign(bytes.begin(), bytes.end());
    }
    if (in.skip_until("z"))
      load_fixed(intro.sig, in.consume_bytespan());
  }

  void
  BEncode::encode(bt_dict_producer& out, const dht::FindIntroMessage& msg)
  {
    out.append("A", "F");
    if (msg.tagName.Empty())
    {
      out.append("O", msg.relayOrder);
      out.append_span("S", msg.location);
    }
    else
    {
      out.append_span("N", msg.tagName);
      out.append("O", msg.relayOrder);
    }
    out.append("T", msg.txID);
    out.append("V", llarp::constants::proto_version);
  }

  void
  BEncode::encode(bt_dict_producer& out, const dht::FindRouterMessage& msg)
  {
    out.append("A", "R");
    out.append("E", msg.exploritory ? 1 : 0);
    out.append("I", msg.iterative ? 1 : 0);
    out.append_span("K", msg.targetKey);
    out.append("T", msg.txid);
    out.append("V", msg.version);
  }

  void
  BEncode::encode(bt_dict_producer& out, const dht::FindHopStatsMessage& msg)
  {
    out.append("A", "H");
    if (msg.targetKey)
      out.append_span("K", *msg.targetKey);
    if (msg.peer)
      out.append_span("P", *msg.peer);
    out.append("T", msg.txid);
    out.append("V", llarp::constants::proto_version);
  }

  void
  BEncode::encode(bt_dict_producer& out, const dht::GotHopStatsMessage& msg)
  {
    out.append("A", "Q");
    out.append_span("K", msg.answerer);
    {
      auto records = out.append_list("R");
      for (const auto& record : msg.records)
      {
        auto nested = records.append_dict();
        nested.append_span("f", record.from);
        nested.append("p", record.successCount);
        nested.append("q", record.timeoutCount);
        nested.append("s", record.failCount);
        nested.append_span("t", record.to);
        nested.append("u", record.lastUpdated.count());
      }
    }
    out.append("T", msg.txid);
    out.append("V", llarp::constants::proto_version);
    out.append_span("Z", msg.Z);
  }

  void
  BEncode::encode(bt_dict_producer& out, const dht::GotIntroMessage& msg)
  {
    out.append("A", "G");
    {
      auto intros = out.append_list("I");
      for (const auto& intro : msg.found)
      {
        auto nested = intros.append_dict();
        encode(nested, intro);
      }
    }
    if (msg.closer)
      out.append_span("K", *msg.closer);
    out.append("T", msg.txid);
    out.append("V", msg.version);
  }

  void
  BEncode::encode(bt_dict_producer& out, const dht::GotRouterMessage& msg)
  {
    out.append("A", "S");
    if (msg.closerTarget)
      out.append_span("K", *msg.closerTarget);
    if (not msg.nearKeys.empty())
    {
      auto near = out.append_list("N");
      for (const auto& key : msg.nearKeys)
        near.append(std::span<const byte_t>{key});
    }
    {
      auto rcs = out.append_list("R");
      for (const auto& rc : msg.foundRCs)
      {
        if (rc.version == 0)
        {
          auto nested = rcs.append_dict();
          encode(nested, rc);
        }
        else if (rc.version == 1)
        {
          auto nested = rcs.append_list();
          encode(nested, rc);
        }
        else
          throw std::invalid_argument{"unsupported rc version"};
      }
    }
    out.append("T", msg.txid);
    out.append("V", msg.version);
  }

  void
  BEncode::encode(bt_dict_producer& out, const dht::PublishIntroMessage& msg)
  {
    out.append("A", "I");
    {
      auto nested = out.append_dict("I");
      encode(nested, msg.introset);
    }
    out.append("O", msg.relayOrder);
    out.append("R", msg.relayed ? 1 : 0);
    out.append("T", msg.txID);
    out.append("V", llarp::constants::proto_version);
  }

  void
  BEncode::encode(bt_dict_producer& out, const dht::FindNameMessage& msg)
  {
    out.append("A", "N");
    out.append_span("H", msg.NameHash);
    out.append("T", msg.TxID);
  }

  void
  BEncode::encode(bt_dict_producer& out, const dht::GotNameMessage& msg)
  {
    out.append("A", "M");
    out.append(
        "D",
        std::span<const byte_t>{
            reinterpret_cast<const byte_t*>(msg.result.ciphertext.data()),
            msg.result.ciphertext.size()});
    out.append_span("N", msg.result.nonce);
    out.append("T", msg.TxID);
  }

  void
  BEncode::decode(bt_dict_consumer& in, dht::FindIntroMessage& msg)
  {
    if (in.skip_until("A") and in.consume_string() != "F")
      throw bt_deserialize_invalid{"unexpected find intro type"};
    if (in.skip_until("N"))
      load_fixed(msg.tagName, in.consume_bytespan());
    if (in.skip_until("O"))
      msg.relayOrder = in.consume_integer<uint64_t>();
    if (in.skip_until("S"))
      load_fixed(msg.location, in.consume_bytespan());
    if (in.skip_until("T"))
      msg.txID = in.consume_integer<uint64_t>();
    if (in.skip_until("V"))
    {
      msg.version = in.consume_integer<uint64_t>();
      if (msg.version != llarp::constants::proto_version)
        throw bt_deserialize_invalid{"unsupported find intro version"};
    }
  }

  void
  BEncode::decode(bt_dict_consumer& in, dht::FindRouterMessage& msg)
  {
    if (in.skip_until("A") and in.consume_string() != "R")
      throw bt_deserialize_invalid{"unexpected find router type"};
    if (in.skip_until("E"))
      msg.exploritory = in.consume_integer<uint64_t>() != 0;
    if (in.skip_until("I"))
      msg.iterative = in.consume_integer<uint64_t>() != 0;
    if (in.skip_until("K"))
      load_fixed(msg.targetKey, in.consume_bytespan());
    if (in.skip_until("T"))
      msg.txid = in.consume_integer<uint64_t>();
    if (in.skip_until("V"))
      msg.version = in.consume_integer<uint64_t>();
  }

  void
  BEncode::decode(bt_dict_consumer& in, dht::FindHopStatsMessage& msg)
  {
    if (in.skip_until("A") and in.consume_string() != "H")
      throw bt_deserialize_invalid{"unexpected find hop stats type"};
    if (in.skip_until("K"))
    {
      RouterID target;
      load_fixed(target, in.consume_bytespan());
      msg.targetKey = target;
    }
    if (in.skip_until("P"))
    {
      RouterID peer;
      load_fixed(peer, in.consume_bytespan());
      msg.peer = peer;
    }
    if (in.skip_until("T"))
      msg.txid = in.consume_integer<uint64_t>();
    if (in.skip_until("V"))
    {
      msg.version = in.consume_integer<uint64_t>();
      if (msg.version != llarp::constants::proto_version)
        throw bt_deserialize_invalid{"unsupported find hop stats version"};
    }
  }

  void
  BEncode::decode(bt_dict_consumer& in, dht::GotHopStatsMessage& msg)
  {
    if (in.skip_until("A") and in.consume_string() != "Q")
      throw bt_deserialize_invalid{"unexpected got hop stats type"};
    if (in.skip_until("K"))
      load_fixed(msg.answerer, in.consume_bytespan());
    if (in.skip_until("R"))
    {
      auto list = in.consume_list_consumer();
      while (not list.is_finished())
      {
        auto nested = list.consume_dict_consumer();
        HopStatsRecord record;
        if (nested.skip_until("f"))
          load_fixed(record.from, nested.consume_bytespan());
        if (nested.skip_until("p"))
          record.successCount = nested.consume_integer<uint64_t>();
        if (nested.skip_until("q"))
          record.timeoutCount = nested.consume_integer<uint64_t>();
        if (nested.skip_until("s"))
          record.failCount = nested.consume_integer<uint64_t>();
        if (nested.skip_until("t"))
          load_fixed(record.to, nested.consume_bytespan());
        if (nested.skip_until("u"))
          record.lastUpdated = llarp_time_t{nested.consume_integer<uint64_t>()};
        if (msg.records.size() >= Profiling::HopStatsReplyCap)
          throw bt_deserialize_invalid{"hop stats reply too large"};
        msg.records.emplace_back(record);
      }
    }
    if (in.skip_until("T"))
      msg.txid = in.consume_integer<uint64_t>();
    if (in.skip_until("V"))
    {
      msg.version = in.consume_integer<uint64_t>();
      if (msg.version != llarp::constants::proto_version)
        throw bt_deserialize_invalid{"unsupported got hop stats version"};
    }
    if (in.skip_until("Z"))
      load_fixed(msg.Z, in.consume_bytespan());
  }

  void
  BEncode::decode(bt_dict_consumer& in, dht::GotIntroMessage& msg)
  {
    if (in.skip_until("A") and in.consume_string() != "G")
      throw bt_deserialize_invalid{"unexpected got intro type"};
    if (in.skip_until("I"))
    {
      auto list = in.consume_list_consumer();
      while (not list.is_finished())
      {
        auto nested = list.consume_dict_consumer();
        decode(nested, msg.found.emplace_back());
      }
    }
    if (in.skip_until("K"))
    {
      dht::Key_t closer;
      load_fixed(closer, in.consume_bytespan());
      msg.closer = closer;
    }
    if (in.skip_until("T"))
      msg.txid = in.consume_integer<uint64_t>();
    if (in.skip_until("V"))
      msg.version = in.consume_integer<uint64_t>();
  }

  void
  BEncode::decode(bt_dict_consumer& in, dht::GotRouterMessage& msg)
  {
    if (in.skip_until("A") and in.consume_string() != "S")
      throw bt_deserialize_invalid{"unexpected got router type"};
    if (in.skip_until("K"))
    {
      msg.closerTarget = std::make_unique<dht::Key_t>();
      load_fixed(*msg.closerTarget, in.consume_bytespan());
    }
    if (in.skip_until("N"))
    {
      auto list = in.consume_list_consumer();
      while (not list.is_finished())
      {
        RouterID id;
        load_fixed(id, list.consume_bytespan());
        msg.nearKeys.emplace_back(id);
      }
    }
    if (in.skip_until("R"))
    {
      auto list = in.consume_list_consumer();
      while (not list.is_finished())
      {
        auto& rc = msg.foundRCs.emplace_back();
        if (list.is_dict())
        {
          auto nested = list.consume_dict_consumer();
          decode(nested, rc);
        }
        else if (list.is_list())
        {
          auto nested = list.consume_list_consumer();
          decode(nested, rc);
        }
        else
          throw bt_deserialize_invalid{"router contact is not a dict or list"};
      }
    }
    if (in.skip_until("T"))
      msg.txid = in.consume_integer<uint64_t>();
    if (in.skip_until("V"))
    {
      msg.version = in.consume_integer<uint64_t>();
      if (msg.version != llarp::constants::proto_version)
        throw bt_deserialize_invalid{"unsupported got router version"};
    }
  }

  void
  BEncode::decode(bt_dict_consumer& in, dht::PublishIntroMessage& msg)
  {
    if (in.skip_until("A") and in.consume_string() != "I")
      throw bt_deserialize_invalid{"unexpected publish intro type"};
    if (in.skip_until("I"))
    {
      auto nested = in.consume_dict_consumer();
      decode(nested, msg.introset);
    }
    if (in.skip_until("O"))
      msg.relayOrder = in.consume_integer<uint64_t>();
    if (in.skip_until("R"))
      msg.relayed = in.consume_integer<uint64_t>() != 0;
    if (in.skip_until("T"))
      msg.txID = in.consume_integer<uint64_t>();
    if (in.skip_until("V"))
      msg.version = in.consume_integer<uint64_t>();
  }

  void
  BEncode::decode(bt_dict_consumer& in, dht::FindNameMessage& msg)
  {
    if (in.skip_until("A") and in.consume_string() != "N")
      throw bt_deserialize_invalid{"unexpected find name type"};
    if (in.skip_until("H"))
      load_fixed(msg.NameHash, in.consume_bytespan());
    if (in.skip_until("T"))
      msg.TxID = in.consume_integer<uint64_t>();
  }

  void
  BEncode::decode(bt_dict_consumer& in, dht::GotNameMessage& msg)
  {
    if (in.skip_until("A") and in.consume_string() != "M")
      throw bt_deserialize_invalid{"unexpected got name type"};
    if (in.skip_until("D"))
    {
      auto bytes = in.consume_bytespan();
      if (bytes.size() > 128)
        throw bt_deserialize_invalid{"name data too big"};
      msg.result.ciphertext.assign(bytes.begin(), bytes.end());
    }
    if (in.skip_until("N"))
      load_fixed(msg.result.nonce, in.consume_bytespan());
    if (in.skip_until("T"))
      msg.TxID = in.consume_integer<uint64_t>();
  }

  void
  BEncode::encode(bt_dict_producer& out, const dht::IMessage& msg)
  {
    if (const auto* m = dynamic_cast<const dht::FindIntroMessage*>(&msg))
      encode(out, *m);
    else if (const auto* m = dynamic_cast<const dht::FindRouterMessage*>(&msg))
      encode(out, *m);
    else if (const auto* m = dynamic_cast<const dht::FindHopStatsMessage*>(&msg))
      encode(out, *m);
    else if (const auto* m = dynamic_cast<const dht::GotHopStatsMessage*>(&msg))
      encode(out, *m);
    else if (const auto* m = dynamic_cast<const dht::GotIntroMessage*>(&msg))
      encode(out, *m);
    else if (const auto* m = dynamic_cast<const dht::GotRouterMessage*>(&msg))
      encode(out, *m);
    else if (const auto* m = dynamic_cast<const dht::PublishIntroMessage*>(&msg))
      encode(out, *m);
    else if (const auto* m = dynamic_cast<const dht::FindNameMessage*>(&msg))
      encode(out, *m);
    else if (const auto* m = dynamic_cast<const dht::GotNameMessage*>(&msg))
      encode(out, *m);
    else
      throw std::invalid_argument{"unhandled dht message type"};
  }
}  // namespace llarp::serialize
