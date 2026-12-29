#include <llarp/serialize.hpp>

#include <llarp/constants/proto.hpp>
#include <llarp/dht/message.hpp>
#include <llarp/exit/exit_messages.hpp>
#include <llarp/exit/policy.hpp>
#include <llarp/messages/discard.hpp>
#include <llarp/routing/dht_message.hpp>
#include <llarp/routing/path_confirm_message.hpp>
#include <llarp/routing/path_latency_message.hpp>
#include <llarp/routing/path_transfer_message.hpp>
#include <llarp/routing/transfer_traffic_message.hpp>
#include <llarp/service/protocol.hpp>
#include <llarp/util/mem.hpp>

#include <stdexcept>

namespace llarp::serialize
{
  void
  BEncode::encode(bt_dict_producer& out, const routing::DataDiscardMessage& msg)
  {
    out.append("A", "D");
    out.append("P", msg.P);
    out.append("S", msg.S);
    out.append("V", msg.version);
  }

  void
  BEncode::decode(bt_dict_consumer& in, routing::DataDiscardMessage& msg)
  {
    if (not in.skip_until("A") or in.consume_string() != "D")
      throw bt_deserialize_invalid{"unexpected data discard type"};
    if (in.skip_until("P"))
      load_fixed(msg.P, in.consume_bytespan());
    if (in.skip_until("S"))
      msg.S = in.consume_integer<uint64_t>();
    if (in.skip_until("V"))
      msg.version = in.consume_integer<uint64_t>();
  }

  void
  BEncode::encode(bt_dict_producer& out, const routing::PathConfirmMessage& msg)
  {
    out.append("A", "P");
    out.append("L", msg.pathLifetime.count());
    out.append("S", msg.S);
    out.append("T", msg.pathCreated.count());
    out.append("V", msg.version);
  }

  void
  BEncode::decode(bt_dict_consumer& in, routing::PathConfirmMessage& msg)
  {
    if (not in.skip_until("A") or in.consume_string() != "P")
      throw bt_deserialize_invalid{"unexpected path confirm type"};
    if (in.skip_until("L"))
      msg.pathLifetime = llarp_time_t{in.consume_integer<uint64_t>()};
    if (in.skip_until("S"))
      msg.S = in.consume_integer<uint64_t>();
    if (in.skip_until("T"))
      msg.pathCreated = llarp_time_t{in.consume_integer<uint64_t>()};
    if (in.skip_until("V"))
      msg.version = in.consume_integer<uint64_t>();
  }

  void
  BEncode::encode(bt_dict_producer& out, const routing::PathLatencyMessage& msg)
  {
    out.append("A", "L");
    if (msg.L)
      out.append("L", msg.L);
    out.append("S", msg.S);
    if (msg.T)
      out.append("T", msg.T);
  }

  void
  BEncode::decode(bt_dict_consumer& in, routing::PathLatencyMessage& msg)
  {
    if (not in.skip_until("A") or in.consume_string() != "L")
      throw bt_deserialize_invalid{"unexpected path latency type"};
    if (in.skip_until("L"))
      msg.L = in.consume_integer<uint64_t>();
    if (in.skip_until("S"))
      msg.S = in.consume_integer<uint64_t>();
    if (in.skip_until("T"))
      msg.T = in.consume_integer<uint64_t>();
  }

  void
  BEncode::encode(bt_dict_producer& out, const routing::PathTransferMessage& msg)
  {
    out.append("A", "T");
    out.append("P", msg.P);
    out.append("S", msg.S);
    {
      auto nested = out.append_dict("T");
      encode(nested, msg.T);
    }
    out.append("V", llarp::constants::proto_version);
    out.append("Y", msg.Y);
  }

  void
  BEncode::decode(bt_dict_consumer& in, routing::PathTransferMessage& msg)
  {
    if (not in.skip_until("A") or in.consume_string() != "T")
      throw bt_deserialize_invalid{"unexpected path transfer type"};
    if (in.skip_until("P"))
      load_fixed(msg.P, in.consume_bytespan());
    if (in.skip_until("S"))
      msg.S = in.consume_integer<uint64_t>();
    if (in.skip_until("T"))
    {
      auto nested = in.consume_dict_consumer();
      decode(nested, msg.T);
    }
    if (in.skip_until("V"))
      msg.version = in.consume_integer<uint64_t>();
    if (in.skip_until("Y"))
      load_fixed(msg.Y, in.consume_bytespan());
  }

  void
  BEncode::encode(bt_dict_producer& out, const routing::TransferTrafficMessage& msg)
  {
    out.append("A", "I");
    out.append("P", static_cast<uint64_t>(msg.protocol));
    out.append("S", msg.S);
    out.append("V", msg.version);
    {
      auto list = out.append_list("X");
      for (const auto& pkt : msg.X)
        list.append(std::span<const byte_t>{pkt});
    }
  }

  void
  BEncode::decode(bt_dict_consumer& in, routing::TransferTrafficMessage& msg)
  {
    if (not in.skip_until("A") or in.consume_string() != "I")
      throw bt_deserialize_invalid{"unexpected transfer traffic type"};
    if (in.skip_until("P"))
      msg.protocol = static_cast<service::ProtocolType>(in.consume_integer<uint64_t>());
    if (in.skip_until("S"))
      msg.S = in.consume_integer<uint64_t>();
    if (in.skip_until("V"))
      msg.version = in.consume_integer<uint64_t>();
    if (in.skip_until("X"))
    {
      auto list = in.consume_list_consumer();
      while (not list.is_finished())
      {
        auto bytes = list.consume_bytespan();
        if (bytes.size() > routing::TransferTrafficMessage::MaxEntrySize)
          throw bt_deserialize_invalid{"transfer traffic payload too large"};
        msg.X.emplace_back(bytes.begin(), bytes.end());
      }
    }
  }

  void
  BEncode::encode(bt_dict_producer& out, const routing::DHTMessage& msg)
  {
    out.append("A", "M");
    {
      auto list = out.append_list("M");
      for (const auto& inner : msg.M)
      {
        auto nested = list.append_dict();
        encode(nested, *inner);
      }
    }
    out.append("S", msg.S);
    out.append("V", llarp::constants::proto_version);
  }

  void
  BEncode::decode(bt_dict_consumer& in, routing::DHTMessage& msg)
  {
    if (not in.skip_until("A") or in.consume_string() != "M")
      throw bt_deserialize_invalid{"unexpected dht routing type"};
    if (in.skip_until("M"))
    {
      auto span = in.consume_list_data();
      dht::Key_t fromKey;
      fromKey.Zero();
      if (not dht::DecodeMesssageList(fromKey, span, msg.M, true))
        throw bt_deserialize_invalid{"dht routing message list"};
    }
    if (in.skip_until("S"))
      msg.S = in.consume_integer<uint64_t>();
    if (in.skip_until("V"))
      msg.V = in.consume_integer<uint64_t>();
  }

  void
  BEncode::encode(bt_dict_producer& out, const routing::ObtainExitMessage& msg)
  {
    out.append("A", "O");
    {
      auto list = out.append_list("B");
      for (const auto& policy : msg.B)
      {
        auto nested = list.append_dict();
        encode(nested, policy);
      }
    }
    out.append("E", msg.E);
    out.append("I", msg.I);
    out.append("S", msg.S);
    out.append("T", msg.T);
    out.append("V", msg.version);
    {
      auto list = out.append_list("W");
      for (const auto& policy : msg.W)
      {
        auto nested = list.append_dict();
        encode(nested, policy);
      }
    }
    out.append("X", msg.X);
    out.append("Z", msg.Z);
  }

  void
  BEncode::decode(bt_dict_consumer& in, routing::ObtainExitMessage& msg)
  {
    if (not in.skip_until("A") or in.consume_string() != "O")
      throw bt_deserialize_invalid{"unexpected obtain exit type"};
    if (in.skip_until("B"))
    {
      auto list = in.consume_list_consumer();
      while (not list.is_finished())
      {
        auto nested = list.consume_dict_consumer();
        decode(nested, msg.B.emplace_back());
      }
    }
    if (in.skip_until("E"))
      msg.E = in.consume_integer<uint64_t>();
    if (in.skip_until("I"))
      load_fixed(msg.I, in.consume_bytespan());
    if (in.skip_until("S"))
      msg.S = in.consume_integer<uint64_t>();
    if (in.skip_until("T"))
      msg.T = in.consume_integer<uint64_t>();
    if (in.skip_until("V"))
      msg.version = in.consume_integer<uint64_t>();
    if (in.skip_until("W"))
    {
      auto list = in.consume_list_consumer();
      while (not list.is_finished())
      {
        auto nested = list.consume_dict_consumer();
        decode(nested, msg.W.emplace_back());
      }
    }
    if (in.skip_until("X"))
      msg.X = in.consume_integer<uint64_t>();
    if (in.skip_until("Z"))
      load_fixed(msg.Z, in.consume_bytespan());
  }

  void
  BEncode::encode(bt_dict_producer& out, const routing::GrantExitMessage& msg)
  {
    out.append("A", "G");
    out.append("S", msg.S);
    out.append("T", msg.T);
    out.append("V", msg.version);
    out.append("Y", msg.Y);
    out.append("Z", msg.Z);
  }

  void
  BEncode::decode(bt_dict_consumer& in, routing::GrantExitMessage& msg)
  {
    if (not in.skip_until("A") or in.consume_string() != "G")
      throw bt_deserialize_invalid{"unexpected grant exit type"};
    if (in.skip_until("S"))
      msg.S = in.consume_integer<uint64_t>();
    if (in.skip_until("T"))
      msg.T = in.consume_integer<uint64_t>();
    if (in.skip_until("V"))
      msg.version = in.consume_integer<uint64_t>();
    if (in.skip_until("Y"))
      load_fixed(msg.Y, in.consume_bytespan());
    if (in.skip_until("Z"))
      load_fixed(msg.Z, in.consume_bytespan());
  }

  void
  BEncode::encode(bt_dict_producer& out, const routing::RejectExitMessage& msg)
  {
    out.append("A", "J");
    out.append("B", msg.B);
    {
      auto list = out.append_list("R");
      for (const auto& policy : msg.R)
      {
        auto nested = list.append_dict();
        encode(nested, policy);
      }
    }
    out.append("S", msg.S);
    out.append("T", msg.T);
    out.append("V", msg.version);
    out.append("Y", msg.Y);
    out.append("Z", msg.Z);
  }

  void
  BEncode::decode(bt_dict_consumer& in, routing::RejectExitMessage& msg)
  {
    if (not in.skip_until("A") or in.consume_string() != "J")
      throw bt_deserialize_invalid{"unexpected reject exit type"};
    if (in.skip_until("B"))
      msg.B = in.consume_integer<uint64_t>();
    if (in.skip_until("R"))
    {
      auto list = in.consume_list_consumer();
      while (not list.is_finished())
      {
        auto nested = list.consume_dict_consumer();
        decode(nested, msg.R.emplace_back());
      }
    }
    if (in.skip_until("S"))
      msg.S = in.consume_integer<uint64_t>();
    if (in.skip_until("T"))
      msg.T = in.consume_integer<uint64_t>();
    if (in.skip_until("V"))
      msg.version = in.consume_integer<uint64_t>();
    if (in.skip_until("Y"))
      load_fixed(msg.Y, in.consume_bytespan());
    if (in.skip_until("Z"))
      load_fixed(msg.Z, in.consume_bytespan());
  }

  void
  BEncode::encode(bt_dict_producer& out, const routing::UpdateExitMessage& msg)
  {
    out.append("A", "U");
    out.append("P", msg.P);
    out.append("S", msg.S);
    out.append("T", msg.T);
    out.append("V", msg.version);
    out.append("Z", msg.Z);
  }

  void
  BEncode::decode(bt_dict_consumer& in, routing::UpdateExitMessage& msg)
  {
    if (not in.skip_until("A") or in.consume_string() != "U")
      throw bt_deserialize_invalid{"unexpected update exit type"};
    if (in.skip_until("P"))
      load_fixed(msg.P, in.consume_bytespan());
    if (in.skip_until("S"))
      msg.S = in.consume_integer<uint64_t>();
    if (in.skip_until("T"))
      msg.T = in.consume_integer<uint64_t>();
    if (in.skip_until("V"))
      msg.version = in.consume_integer<uint64_t>();
    if (in.skip_until("Z"))
      load_fixed(msg.Z, in.consume_bytespan());
  }

  void
  BEncode::encode(bt_dict_producer& out, const routing::UpdateExitVerifyMessage& msg)
  {
    out.append("A", "V");
    out.append("S", msg.S);
    out.append("T", msg.T);
    out.append("V", msg.version);
  }

  void
  BEncode::decode(bt_dict_consumer& in, routing::UpdateExitVerifyMessage& msg)
  {
    if (not in.skip_until("A") or in.consume_string() != "V")
      throw bt_deserialize_invalid{"unexpected update exit verify type"};
    if (in.skip_until("S"))
      msg.S = in.consume_integer<uint64_t>();
    if (in.skip_until("T"))
      msg.T = in.consume_integer<uint64_t>();
    if (in.skip_until("V"))
      msg.version = in.consume_integer<uint64_t>();
  }

  void
  BEncode::encode(bt_dict_producer& out, const routing::CloseExitMessage& msg)
  {
    out.append("A", "C");
    out.append("S", msg.S);
    out.append("V", msg.version);
    out.append("Y", msg.Y);
    out.append("Z", msg.Z);
  }

  void
  BEncode::decode(bt_dict_consumer& in, routing::CloseExitMessage& msg)
  {
    if (not in.skip_until("A") or in.consume_string() != "C")
      throw bt_deserialize_invalid{"unexpected close exit type"};
    if (in.skip_until("S"))
      msg.S = in.consume_integer<uint64_t>();
    if (in.skip_until("V"))
      msg.version = in.consume_integer<uint64_t>();
    if (in.skip_until("Y"))
      load_fixed(msg.Y, in.consume_bytespan());
    if (in.skip_until("Z"))
      load_fixed(msg.Z, in.consume_bytespan());
  }

  void
  BEncode::encode(bt_dict_producer& out, const service::ProtocolFrame& frame, bool is_unsigned)
  {
    out.append("A", "H");
    if (not IsZero(frame.C))
      out.append("C", frame.C);
    if (frame.D.size() > 0)
      out.append("D", frame.D);
    out.append("F", frame.F);
    if (not frame.N.IsZero())
      out.append("N", frame.N);
    if (frame.R)
      out.append("R", frame.R);
    if (not frame.T.IsZero())
      out.append("T", frame.T);
    out.append("V", frame.version);
    if (is_unsigned)
    {
      static constexpr Signature ZeroSig{};
      out.append("Z", ZeroSig);
    }
    else
    {
      out.append("Z", frame.Z);
    }
  }

  void
  BEncode::decode(bt_dict_consumer& in, service::ProtocolFrame& frame)
  {
    if (not in.skip_until("A") or in.consume_string() != "H")
      throw bt_deserialize_invalid{"unexpected protocol frame type"};
    if (in.skip_until("C"))
      load_fixed(frame.C, in.consume_bytespan());
    if (in.skip_until("D"))
    {
      auto bytes = in.consume_bytespan();
      frame.D = bytes;
      if (frame.D.size() != bytes.size())
        throw bt_deserialize_invalid{"protocol frame payload too large"};
    }
    if (in.skip_until("F"))
      load_fixed(frame.F, in.consume_bytespan());
    if (in.skip_until("N"))
      load_fixed(frame.N, in.consume_bytespan());
    if (in.skip_until("R"))
      frame.R = in.consume_integer<uint64_t>();
    if (in.skip_until("S"))
      frame.S = in.consume_integer<uint64_t>();
    if (in.skip_until("T"))
      load_fixed(frame.T, in.consume_bytespan());
    if (in.skip_until("V"))
    {
      frame.version = in.consume_integer<uint64_t>();
      if (frame.version != llarp::constants::proto_version)
        throw bt_deserialize_invalid{"unsupported protocol frame version"};
    }
    if (in.skip_until("Z"))
      load_fixed(frame.Z, in.consume_bytespan());
  }

  void
  BEncode::encode(bt_dict_producer& out, const routing::IMessage& msg)
  {
    // Check hot data-plane routing message types first to avoid cascading RTTI checks.
    if (const auto* m = dynamic_cast<const routing::PathTransferMessage*>(&msg))
      encode(out, *m);
    else if (const auto* m = dynamic_cast<const routing::TransferTrafficMessage*>(&msg))
      encode(out, *m);
    else if (const auto* m = dynamic_cast<const service::ProtocolFrame*>(&msg))
      encode(out, *m);
    else if (const auto* m = dynamic_cast<const routing::PathLatencyMessage*>(&msg))
      encode(out, *m);
    else if (const auto* m = dynamic_cast<const routing::DHTMessage*>(&msg))
      encode(out, *m);
    else if (const auto* m = dynamic_cast<const routing::DataDiscardMessage*>(&msg))
      encode(out, *m);
    else if (const auto* m = dynamic_cast<const routing::PathConfirmMessage*>(&msg))
      encode(out, *m);
    else if (const auto* m = dynamic_cast<const routing::ObtainExitMessage*>(&msg))
      encode(out, *m);
    else if (const auto* m = dynamic_cast<const routing::GrantExitMessage*>(&msg))
      encode(out, *m);
    else if (const auto* m = dynamic_cast<const routing::RejectExitMessage*>(&msg))
      encode(out, *m);
    else if (const auto* m = dynamic_cast<const routing::UpdateExitMessage*>(&msg))
      encode(out, *m);
    else if (const auto* m = dynamic_cast<const routing::UpdateExitVerifyMessage*>(&msg))
      encode(out, *m);
    else if (const auto* m = dynamic_cast<const routing::CloseExitMessage*>(&msg))
      encode(out, *m);
    else
      throw std::invalid_argument{"unhandled routing message type"};
  }
}  // namespace llarp::serialize
