#pragma once

#include <llarp/encoding/bt.hpp>
#include <llarp/util/types.hpp>

#include <cstring>
#include <span>
#include <stdexcept>
#include <string_view>

namespace llarp
{
  struct AddressInfo;
  struct BootstrapList;
  struct DHTImmediateMessage;
  struct DiscardMessage;
  struct ExitInfo;
  struct ILinkMessage;
  struct LinkIntroMessage;
  struct LR_CommitMessage;
  struct LR_CommitRecord;
  struct LR_StatusMessage;
  struct LR_StatusRecord;
  struct Profiling;
  struct RelayDownstreamMessage;
  struct RelayUpstreamMessage;
  struct RouterContact;
  struct RouterProfile;
  struct RouterVersion;

  namespace dht
  {
    struct FindIntroMessage;
    struct FindNameMessage;
    struct FindRouterMessage;
    struct GotIntroMessage;
    struct GotNameMessage;
    struct GotRouterMessage;
    struct IMessage;
    struct PublishIntroMessage;
  }  // namespace dht

  namespace exit
  {
    struct Policy;
  }

  namespace net
  {
    struct ProtocolInfo;
    struct TrafficPolicy;
  }  // namespace net

  namespace routing
  {
    struct CloseExitMessage;
    struct DataDiscardMessage;
    struct DHTMessage;
    struct GrantExitMessage;
    struct IMessage;
    struct ObtainExitMessage;
    struct PathConfirmMessage;
    struct PathLatencyMessage;
    struct PathTransferMessage;
    struct RejectExitMessage;
    struct TransferTrafficMessage;
    struct UpdateExitMessage;
    struct UpdateExitVerifyMessage;
  }  // namespace routing

  namespace service
  {
    struct EncryptedIntroSet;
    struct Identity;
    struct Introduction;
    struct IntroSet;
    struct ProtocolFrame;
    struct ProtocolMessage;
    struct ServiceInfo;
  }  // namespace service

  namespace serialize
  {
    enum class SerializationFormat : uint8_t
    {
      BEncode,
      ASN1DER,
    };

    class BEncode
    {
     public:
      template <typename T>
      static void
      load_fixed(T& out, std::span<const byte_t> in)
      {
        if (in.size() != out.size())
          throw bt_deserialize_invalid{"bencode string has the wrong size"};
        if (not in.empty())
          std::memcpy(out.data(), in.data(), in.size());
      }

      template <typename T>
      static void
      encode_buffer(std::span<byte_t>& buf, const T& value)
      {
        if constexpr (requires(bt_dict_producer& d, bt_list_producer& l) {
                        encode(d, value);
                        encode(l, value);
                      })
        {
          if (value.version == 0)
          {
            bt_dict_producer out{reinterpret_cast<char*>(buf.data()), buf.size()};
            encode(out, value);
            buf = buf.subspan(out.view().size());
          }
          else if (value.version == 1)
          {
            bt_list_producer out{reinterpret_cast<char*>(buf.data()), buf.size()};
            encode(out, value);
            buf = buf.subspan(out.view().size());
          }
          else
            throw std::invalid_argument{"unsupported version"};
        }
        else if constexpr (requires(bt_list_producer& l) { encode(l, value); })
        {
          bt_list_producer out{reinterpret_cast<char*>(buf.data()), buf.size()};
          encode(out, value);
          buf = buf.subspan(out.view().size());
        }
        else
        {
          bt_dict_producer out{reinterpret_cast<char*>(buf.data()), buf.size()};
          encode(out, value);
          buf = buf.subspan(out.view().size());
        }
      }

      template <typename T>
      static void
      decode_buffer(std::span<const byte_t>& buf, T& value)
      {
        if constexpr (requires(bt_dict_consumer& d, bt_list_consumer& l) {
                        decode(d, value);
                        decode(l, value);
                      })
        {
          if (buf.empty())
            throw bt_deserialize_invalid{"empty buffer"};
          if (buf.front() == 'd')
          {
            bt_dict_consumer in{buf};
            decode(in, value);
            in.consume_end();
            buf = buf.subspan(in.consumed_bytes());
          }
          else if (buf.front() == 'l')
          {
            bt_list_consumer in{buf};
            decode(in, value);
            in.consume_end();
            buf = buf.subspan(in.consumed_bytes());
          }
          else
            throw bt_deserialize_invalid{"expected dict or list"};
        }
        else if constexpr (requires(bt_list_consumer& l) { decode(l, value); })
        {
          bt_list_consumer in{buf};
          decode(in, value);
          in.consume_end();
          buf = buf.subspan(in.consumed_bytes());
        }
        else
        {
          bt_dict_consumer in{buf};
          decode(in, value);
          in.consume_end();
          buf = buf.subspan(in.consumed_bytes());
        }
      }

      static void
      encode(bt_dict_producer& out, const DiscardMessage& msg);
      static void
      decode(bt_dict_consumer& in, DiscardMessage& msg);

      static void
      encode(bt_dict_producer& out, const RelayUpstreamMessage& msg);
      static void
      decode(bt_dict_consumer& in, RelayUpstreamMessage& msg);

      static void
      encode(bt_dict_producer& out, const RelayDownstreamMessage& msg);
      static void
      decode(bt_dict_consumer& in, RelayDownstreamMessage& msg);

      static void
      encode(bt_dict_producer& out, const LinkIntroMessage& msg);
      static void
      decode(bt_dict_consumer& in, LinkIntroMessage& msg);

      static void
      encode(bt_dict_producer& out, const LR_CommitMessage& msg);
      static void
      decode(bt_dict_consumer& in, LR_CommitMessage& msg);

      static void
      encode(bt_dict_producer& out, const LR_StatusMessage& msg);
      static void
      decode(bt_dict_consumer& in, LR_StatusMessage& msg);

      static void
      encode(bt_dict_producer& out, const DHTImmediateMessage& msg);
      static void
      decode(bt_dict_consumer& in, DHTImmediateMessage& msg);

      static void
      encode(bt_dict_producer& out, const ILinkMessage& msg);

      static void
      encode(bt_dict_producer& out, const LR_CommitRecord& record);
      static void
      decode(bt_dict_consumer& in, LR_CommitRecord& record);

      static void
      encode(bt_dict_producer& out, const LR_StatusRecord& record);
      static void
      decode(bt_dict_consumer& in, LR_StatusRecord& record);

      static void
      encode(bt_dict_producer& out, const AddressInfo& addr);
      static void
      decode(bt_dict_consumer& in, AddressInfo& addr);

      static void
      encode(bt_list_producer& out, const RouterVersion& version);
      static void
      decode(bt_list_consumer& in, RouterVersion& version);

      static void
      encode(bt_dict_producer& out, const RouterContact& rc);
      static void
      decode(bt_dict_consumer& in, RouterContact& rc);
      static void
      encode(bt_list_producer& out, const RouterContact& rc);
      static void
      decode(bt_list_consumer& in, RouterContact& rc);

      static void
      encode(bt_list_producer& out, const BootstrapList& list);
      static void
      decode(bt_list_consumer& in, BootstrapList& list);

      static void
      encode(bt_dict_producer& out, const service::EncryptedIntroSet& intro);
      static void
      decode(bt_dict_consumer& in, service::EncryptedIntroSet& intro);

      static void
      encode(bt_dict_producer& out, const dht::IMessage& msg);

      static void
      encode(bt_dict_producer& out, const dht::FindIntroMessage& msg);
      static void
      decode(bt_dict_consumer& in, dht::FindIntroMessage& msg);

      static void
      encode(bt_dict_producer& out, const dht::FindRouterMessage& msg);
      static void
      decode(bt_dict_consumer& in, dht::FindRouterMessage& msg);

      static void
      encode(bt_dict_producer& out, const dht::GotIntroMessage& msg);
      static void
      decode(bt_dict_consumer& in, dht::GotIntroMessage& msg);

      static void
      encode(bt_dict_producer& out, const dht::GotRouterMessage& msg);
      static void
      decode(bt_dict_consumer& in, dht::GotRouterMessage& msg);

      static void
      encode(bt_dict_producer& out, const dht::PublishIntroMessage& msg);
      static void
      decode(bt_dict_consumer& in, dht::PublishIntroMessage& msg);

      static void
      encode(bt_dict_producer& out, const dht::FindNameMessage& msg);
      static void
      decode(bt_dict_consumer& in, dht::FindNameMessage& msg);

      static void
      encode(bt_dict_producer& out, const dht::GotNameMessage& msg);
      static void
      decode(bt_dict_consumer& in, dht::GotNameMessage& msg);

      static void
      encode(bt_dict_producer& out, const routing::IMessage& msg);

      static void
      encode(bt_dict_producer& out, const routing::DataDiscardMessage& msg);
      static void
      decode(bt_dict_consumer& in, routing::DataDiscardMessage& msg);

      static void
      encode(bt_dict_producer& out, const routing::PathConfirmMessage& msg);
      static void
      decode(bt_dict_consumer& in, routing::PathConfirmMessage& msg);

      static void
      encode(bt_dict_producer& out, const routing::PathLatencyMessage& msg);
      static void
      decode(bt_dict_consumer& in, routing::PathLatencyMessage& msg);

      static void
      encode(bt_dict_producer& out, const routing::PathTransferMessage& msg);
      static void
      decode(bt_dict_consumer& in, routing::PathTransferMessage& msg);

      static void
      encode(bt_dict_producer& out, const routing::TransferTrafficMessage& msg);
      static void
      decode(bt_dict_consumer& in, routing::TransferTrafficMessage& msg);

      static void
      encode(bt_dict_producer& out, const routing::DHTMessage& msg);
      static void
      decode(bt_dict_consumer& in, routing::DHTMessage& msg);

      static void
      encode(bt_dict_producer& out, const routing::ObtainExitMessage& msg);
      static void
      decode(bt_dict_consumer& in, routing::ObtainExitMessage& msg);

      static void
      encode(bt_dict_producer& out, const routing::GrantExitMessage& msg);
      static void
      decode(bt_dict_consumer& in, routing::GrantExitMessage& msg);

      static void
      encode(bt_dict_producer& out, const routing::RejectExitMessage& msg);
      static void
      decode(bt_dict_consumer& in, routing::RejectExitMessage& msg);

      static void
      encode(bt_dict_producer& out, const routing::UpdateExitMessage& msg);
      static void
      decode(bt_dict_consumer& in, routing::UpdateExitMessage& msg);

      static void
      encode(bt_dict_producer& out, const routing::UpdateExitVerifyMessage& msg);
      static void
      decode(bt_dict_consumer& in, routing::UpdateExitVerifyMessage& msg);

      static void
      encode(bt_dict_producer& out, const routing::CloseExitMessage& msg);
      static void
      decode(bt_dict_consumer& in, routing::CloseExitMessage& msg);

      static void
      encode(bt_dict_producer& out, const service::Introduction& intro);
      static void
      decode(bt_dict_consumer& in, service::Introduction& intro);

      static void
      encode(bt_dict_producer& out, const service::ServiceInfo& info);
      static void
      decode(bt_dict_consumer& in, service::ServiceInfo& info);

      static void
      encode(bt_dict_producer& out, const service::Identity& ident);
      static void
      decode(bt_dict_consumer& in, service::Identity& ident);

      static void
      encode(bt_dict_producer& out, const service::IntroSet& intro);
      static void
      decode(bt_dict_consumer& in, service::IntroSet& intro);

      static void
      encode(bt_dict_producer& out, const service::ProtocolMessage& msg);
      static void
      decode(bt_dict_consumer& in, service::ProtocolMessage& msg);

      static void
      encode(bt_dict_producer& out, const service::ProtocolFrame& frame);
      static void
      decode(bt_dict_consumer& in, service::ProtocolFrame& frame);

      static void
      encode(bt_list_producer& out, const net::ProtocolInfo& info);
      static void
      decode(bt_list_consumer& in, net::ProtocolInfo& info);

      static void
      encode(bt_dict_producer& out, const net::TrafficPolicy& policy);
      static void
      decode(bt_dict_consumer& in, net::TrafficPolicy& policy);

      static void
      encode(bt_dict_producer& out, const ExitInfo& info);
      static void
      decode(bt_dict_consumer& in, ExitInfo& info);

      static void
      encode(bt_dict_producer& out, const exit::Policy& policy);
      static void
      decode(bt_dict_consumer& in, exit::Policy& policy);

      static void
      encode(bt_dict_producer& out, const RouterProfile& profile);
      static void
      decode(bt_dict_consumer& in, RouterProfile& profile);

      static void
      encode(bt_dict_producer& out, const Profiling& profiling);
      static void
      decode(bt_dict_consumer& in, Profiling& profiling);
    };

    template <typename T, SerializationFormat codec = SerializationFormat::BEncode>
    void
    Encode(std::span<byte_t>& buf, const T& value)
    {
      switch (codec)
      {
        case SerializationFormat::BEncode:
          BEncode::encode_buffer(buf, value);
          break;
        case SerializationFormat::ASN1DER:
          throw std::invalid_argument{"ASN1DER is not supported yet"};
      }
    }

    template <typename T, SerializationFormat codec = SerializationFormat::BEncode>
    void
    Decode(std::span<const byte_t>& buf, T& value)
    {
      switch (codec)
      {
        case SerializationFormat::BEncode:
          BEncode::decode_buffer(buf, value);
          break;
        case SerializationFormat::ASN1DER:
          throw std::invalid_argument{"ASN1DER is not supported yet"};
      }
    }
  }  // namespace serialize
}  // namespace llarp
