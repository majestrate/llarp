#include <llarp/serialize.hpp>

#include <llarp/constants/proto.hpp>
#include <llarp/dht/message.hpp>
#include <llarp/messages/dht_immediate.hpp>
#include <llarp/messages/discard.hpp>
#include <llarp/messages/link_intro.hpp>
#include <llarp/messages/link_message.hpp>
#include <llarp/messages/relay.hpp>
#include <llarp/messages/relay_commit.hpp>
#include <llarp/messages/relay_status.hpp>
#include <llarp/constants/path.hpp>
#include <llarp/router_contact.hpp>
#include <llarp/util/buffer.hpp>

#include <cstring>
#include <memory>
#include <stdexcept>

namespace llarp::serialize
{
  namespace
  {
    void
    require_type(bt_dict_consumer& in, char type)
    {
      auto [key, value] = in.next_string();
      if (key != "a" or value.size() != 1 or value.front() != type)
        throw bt_deserialize_invalid{"unexpected link message type"};
    }

    void
    read_version(bt_dict_consumer& in, uint64_t& version)
    {
      auto [key, value] = in.next_integer<uint64_t>();
      if (key != "v" or value != llarp::constants::proto_version)
        throw bt_deserialize_invalid{"unsupported link message version"};
      version = value;
    }

    void
    read_relay_version(bt_dict_consumer& in, uint64_t& version)
    {
      if (in.is_finished() or in.key() != "v")
      {
        version = RELAY_VERSION_LEGACY;
        return;
      }
      const auto value = in.consume_integer<uint64_t>();
      if (value != RELAY_VERSION_LEGACY and value != RELAY_VERSION_ECN)
        throw bt_deserialize_invalid{"unsupported relay message version"};
      version = value;
    }

    template <size_t N>
    void
    encode_frames(bt_dict_producer& out, const std::array<EncryptedFrame, N>& frames)
    {
      auto list = out.append_list("c");
      for (const auto& frame : frames)
        list.append(std::span<const byte_t>{frame});
    }

    template <size_t N>
    void
    decode_frames(bt_dict_consumer& in, std::array<EncryptedFrame, N>& frames)
    {
      auto list = in.consume_list_consumer();
      for (auto& frame : frames)
      {
        if (list.is_finished())
          throw bt_deserialize_invalid{"short encrypted frame list"};
        auto bytes = list.consume_bytespan();
        static_cast<Encrypted<EncryptedFrameSize>&>(frame) = bytes;
        if (frame.size() != bytes.size())
          throw bt_deserialize_invalid{"encrypted frame too large"};
      }
      if (not list.is_finished())
        throw bt_deserialize_invalid{"long encrypted frame list"};
    }
  }  // namespace

  void
  BEncode::encode(bt_dict_producer& out, const DiscardMessage&)
  {
    out.append("a", "x");
  }

  void
  BEncode::decode(bt_dict_consumer& in, DiscardMessage&)
  {
    require_type(in, 'x');
    in.finish();
  }

  void
  BEncode::encode(bt_dict_producer& out, const RelayUpstreamMessage& msg)
  {
    out.append("a", "u");
    out.append("p", msg.pathid);
    out.append("v", msg.version);
    out.append("x", msg.X);
    out.append("y", msg.Y);
  }

  void
  BEncode::decode(bt_dict_consumer& in, RelayUpstreamMessage& msg)
  {
    require_type(in, 'u');
    {
      auto [key, value] = in.next_span();
      if (key != "p")
        throw bt_deserialize_invalid{"relay upstream missing path id"};
      load_fixed(msg.pathid, value);
    }
    read_relay_version(in, msg.version);
    {
      auto [key, value] = in.next_span();
      if (key != "x")
        throw bt_deserialize_invalid{"relay upstream missing payload"};
      msg.X = value;
      if (msg.X.size() != value.size())
        throw bt_deserialize_invalid{"relay upstream payload too large"};
    }
    {
      auto [key, value] = in.next_span();
      if (key != "y")
        throw bt_deserialize_invalid{"relay upstream missing nonce"};
      load_fixed(msg.Y, value);
    }
    in.finish();
  }

  void
  BEncode::encode(bt_dict_producer& out, const RelayDownstreamMessage& msg)
  {
    out.append("a", "d");
    out.append("p", msg.pathid);
    out.append("v", msg.version);
    out.append("x", msg.X);
    out.append("y", msg.Y);
  }

  void
  BEncode::decode(bt_dict_consumer& in, RelayDownstreamMessage& msg)
  {
    require_type(in, 'd');
    {
      auto [key, value] = in.next_span();
      if (key != "p")
        throw bt_deserialize_invalid{"relay downstream missing path id"};
      load_fixed(msg.pathid, value);
    }
    read_relay_version(in, msg.version);
    {
      auto [key, value] = in.next_span();
      if (key != "x")
        throw bt_deserialize_invalid{"relay downstream missing payload"};
      msg.X = value;
      if (msg.X.size() != value.size())
        throw bt_deserialize_invalid{"relay downstream payload too large"};
    }
    {
      auto [key, value] = in.next_span();
      if (key != "y")
        throw bt_deserialize_invalid{"relay downstream missing nonce"};
      load_fixed(msg.Y, value);
    }
    in.finish();
  }

  void
  BEncode::encode(bt_dict_producer& out, const LinkIntroMessage& msg)
  {
    out.append("a", "i");
    out.append("n", msg.N);
    out.append("p", msg.P);
    if (msg.rc.version == 0)
    {
      auto nested = out.append_dict("r");
      encode(nested, msg.rc);
    }
    else if (msg.rc.version == 1)
    {
      auto nested = out.append_list("r");
      encode(nested, msg.rc);
    }
    else
      throw std::invalid_argument{"unsupported rc version"};
    out.append("v", llarp::constants::proto_version);
    out.append("z", msg.Z);
  }

  void
  BEncode::decode(bt_dict_consumer& in, LinkIntroMessage& msg)
  {
    require_type(in, 'i');
    {
      auto [key, value] = in.next_span();
      if (key != "n")
        throw bt_deserialize_invalid{"link intro missing nonce"};
      load_fixed(msg.N, value);
    }
    {
      auto [key, value] = in.next_integer<uint64_t>();
      if (key != "p")
        throw bt_deserialize_invalid{"link intro missing pivot"};
      msg.P = value;
    }
    {
      if (in.key() != "r")
        throw bt_deserialize_invalid{"link intro missing router contact"};
      if (in.is_dict())
      {
        auto nested = in.consume_dict_consumer();
        decode(nested, msg.rc);
      }
      else if (in.is_list())
      {
        auto nested = in.consume_list_consumer();
        decode(nested, msg.rc);
      }
      else
        throw bt_deserialize_invalid{"link intro router contact"};
    }
    read_version(in, msg.version);
    {
      auto [key, value] = in.next_span();
      if (key != "z")
        throw bt_deserialize_invalid{"link intro missing signature"};
      load_fixed(msg.Z, value);
    }
    in.finish();
  }

  void
  BEncode::encode(bt_dict_producer& out, const LR_CommitMessage& msg)
  {
    out.append("a", "c");
    encode_frames(out, msg.frames);
    out.append("v", llarp::constants::proto_version);
  }

  void
  BEncode::decode(bt_dict_consumer& in, LR_CommitMessage& msg)
  {
    require_type(in, 'c');
    if (in.key() != "c")
      throw bt_deserialize_invalid{"relay commit missing frames"};
    // so we dont put it into the shitty queue
    msg.pathid.Fill('c');
    decode_frames(in, msg.frames);
    read_version(in, msg.version);
    in.finish();
  }

  void
  BEncode::encode(bt_dict_producer& out, const LR_StatusMessage& msg)
  {
    out.append("a", "s");
    encode_frames(out, msg.frames);
    out.append("p", msg.pathid);
    out.append("s", msg.status);
    out.append("v", llarp::constants::proto_version);
  }

  void
  BEncode::decode(bt_dict_consumer& in, LR_StatusMessage& msg)
  {
    require_type(in, 's');
    if (in.key() != "c")
      throw bt_deserialize_invalid{"relay status missing frames"};
    decode_frames(in, msg.frames);
    {
      auto [key, value] = in.next_span();
      if (key != "p")
        throw bt_deserialize_invalid{"relay status missing path id"};
      load_fixed(msg.pathid, value);
    }
    {
      auto [key, value] = in.next_integer<uint64_t>();
      if (key != "s")
        throw bt_deserialize_invalid{"relay status missing status"};
      msg.status = value;
    }
    read_version(in, msg.version);
    in.finish();
  }

  void
  BEncode::encode(bt_dict_producer& out, const DHTImmediateMessage& msg)
  {
    out.append("a", "m");
    {
      auto list = out.append_list("m");
      for (const auto& inner : msg.msgs)
      {
        auto nested = list.append_dict();
        encode(nested, *inner);
      }
    }
    out.append("v", llarp::constants::proto_version);
  }

  void
  BEncode::decode(bt_dict_consumer& in, DHTImmediateMessage& msg)
  {
    require_type(in, 'm');
    if (in.key() != "m")
      throw bt_deserialize_invalid{"dht immediate missing messages"};
    auto span = in.consume_list_data();
    const auto from = msg.session ? dht::Key_t{msg.session->GetPubKey()} : dht::Key_t{};
    if (not dht::DecodeMesssageList(from, span, msg.msgs))
      throw bt_deserialize_invalid{"dht immediate message list"};
    read_version(in, msg.version);
    in.finish();
  }

  void
  BEncode::encode(bt_dict_producer& out, const ILinkMessage& msg)
  {
    if (const auto* m = dynamic_cast<const DiscardMessage*>(&msg))
      encode(out, *m);
    else if (const auto* m = dynamic_cast<const DHTImmediateMessage*>(&msg))
      encode(out, *m);
    else if (const auto* m = dynamic_cast<const LinkIntroMessage*>(&msg))
      encode(out, *m);
    else if (const auto* m = dynamic_cast<const LR_CommitMessage*>(&msg))
      encode(out, *m);
    else if (const auto* m = dynamic_cast<const LR_StatusMessage*>(&msg))
      encode(out, *m);
    else if (const auto* m = dynamic_cast<const RelayDownstreamMessage*>(&msg))
      encode(out, *m);
    else if (const auto* m = dynamic_cast<const RelayUpstreamMessage*>(&msg))
      encode(out, *m);
    else
      throw std::invalid_argument{"unhandled link message type"};
  }

  void
  BEncode::encode(bt_dict_producer& out, const LR_CommitRecord& record)
  {
    out.append("c", record.commkey);
    out.append("i", record.nextHop);
    if (record.lifetime > 10s and record.lifetime < path::default_lifetime)
      out.append("l", record.lifetime.count());
    out.append("n", record.tunnelNonce);
    out.append("r", record.rxid);
    out.append("t", record.txid);
    if (record.nextRC)
    {
      if (record.nextRC->version == 0)
      {
        auto nested = out.append_dict("u");
        encode(nested, *record.nextRC);
      }
      else if (record.nextRC->version == 1)
      {
        auto nested = out.append_list("u");
        encode(nested, *record.nextRC);
      }
      else
        throw std::invalid_argument{"unsupported rc version"};
    }
    out.append("v", llarp::constants::proto_version);
  }

  void
  BEncode::decode(bt_dict_consumer& in, LR_CommitRecord& record)
  {
    if (in.skip_until("c"))
      load_fixed(record.commkey, in.consume_bytespan());
    if (in.skip_until("i"))
      load_fixed(record.nextHop, in.consume_bytespan());
    if (in.skip_until("l"))
      record.lifetime = llarp_time_t{in.consume_integer<uint64_t>()};
    if (in.skip_until("n"))
      load_fixed(record.tunnelNonce, in.consume_bytespan());
    if (in.skip_until("r"))
      load_fixed(record.rxid, in.consume_bytespan());
    if (in.skip_until("t"))
      load_fixed(record.txid, in.consume_bytespan());
    if (in.skip_until("u"))
    {
      record.nextRC = std::make_unique<RouterContact>();
      if (in.is_dict())
      {
        auto nested = in.consume_dict_consumer();
        decode(nested, *record.nextRC);
      }
      else if (in.is_list())
      {
        auto nested = in.consume_list_consumer();
        decode(nested, *record.nextRC);
      }
      else
        throw bt_deserialize_invalid{"commit record router contact"};
    }
    if (in.skip_until("v"))
    {
      record.version = in.consume_integer<uint64_t>();
      if (record.version != llarp::constants::proto_version)
        throw bt_deserialize_invalid{"unsupported commit record version"};
    }
  }

  void
  BEncode::encode(bt_dict_producer& out, const LR_StatusRecord& record)
  {
    out.append("s", record.status);
    out.append("v", llarp::constants::proto_version);
  }

  void
  BEncode::decode(bt_dict_consumer& in, LR_StatusRecord& record)
  {
    if (in.skip_until("s"))
      record.status = in.consume_integer<uint64_t>();
    if (in.skip_until("v"))
    {
      record.version = in.consume_integer<uint64_t>();
      if (record.version != llarp::constants::proto_version)
        throw bt_deserialize_invalid{"unsupported status record version"};
    }
  }
}  // namespace llarp::serialize
