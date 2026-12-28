#include <llarp/util/alloc.h>
#include <llarp/dns/message.hpp>
#include <llarp/encoding/endian.hpp>

#include <llarp/dns/dns.hpp>
#include <llarp/dns/srv_data.hpp>
#include <llarp/util/buffer.hpp>
#include <llarp/util/logging.hpp>
#include <llarp/net/ip.hpp>

#include <array>
#include <fmt/ranges.h>
#include <algorithm>

namespace llarp::dns
{
  static auto logcat = log::Cat("dns");

  bool
  MessageHeader::Encode(std::span<byte_t>& buf) const
  {
    if (!llarp::span_put_uint16(buf, id))
      return false;
    if (!llarp::span_put_uint16(buf, fields))
      return false;
    if (!llarp::span_put_uint16(buf, qd_count))
      return false;
    if (!llarp::span_put_uint16(buf, an_count))
      return false;
    if (!llarp::span_put_uint16(buf, ns_count))
      return false;
    return llarp::span_put_uint16(buf, ar_count);
  }

  bool
  MessageHeader::Decode(std::span<byte_t>& buf)
  {
    if (!llarp::span_read_uint16(buf, id))
      return false;
    if (!llarp::span_read_uint16(buf, fields))
      return false;
    if (!llarp::span_read_uint16(buf, qd_count))
      return false;
    if (!llarp::span_read_uint16(buf, an_count))
      return false;
    if (!llarp::span_read_uint16(buf, ns_count))
      return false;
    if (!llarp::span_read_uint16(buf, ar_count))
      return false;
    return true;
  }

  Message::Message(Message&& other)
      : hdr_id(std::move(other.hdr_id))
      , hdr_fields(std::move(other.hdr_fields))
      , expected_qd_count(other.expected_qd_count)
      , expected_an_count(other.expected_an_count)
      , questions(std::move(other.questions))
      , answers(std::move(other.answers))
      , authorities(std::move(other.authorities))
      , additional(std::move(other.additional))
  {}

  Message::Message(const Message& other)
      : hdr_id(other.hdr_id)
      , hdr_fields(other.hdr_fields)
      , expected_qd_count(other.expected_qd_count)
      , expected_an_count(other.expected_an_count)
      , questions(other.questions)
      , answers(other.answers)
      , authorities(other.authorities)
      , additional(other.additional)
  {}

  Message::Message(const MessageHeader& hdr)
      : hdr_id(hdr.id)
      , hdr_fields(hdr.fields)
      , expected_qd_count(hdr.qd_count)
      , expected_an_count(hdr.an_count)
  {}

  Message::Message(const Question& question) : hdr_id{0}, hdr_fields{}
  {
    questions.emplace_back(question);
  }

  bool
  Message::Encode(std::span<byte_t>& buf) const
  {
    MessageHeader hdr;
    hdr.id = hdr_id;
    hdr.fields = hdr_fields;
    hdr.qd_count = questions.size();
    hdr.an_count = answers.size();
    hdr.ns_count = 0;
    hdr.ar_count = 0;

    if (!hdr.Encode(buf))
      return false;

    for (const auto& question : questions)
      if (!question.Encode(buf))
        return false;

    for (const auto& answer : answers)
      if (!answer.Encode(buf))
        return false;

    return true;
  }

  bool
  Message::Decode(std::span<byte_t>& buf)
  {
    // Minimum wire sizes: Question >= 5 bytes (1 root + 2 qtype + 2 qclass),
    // ResourceRecord >= 12 bytes (2 name + 2 type + 2 class + 4 ttl + 2 rdlen).
    constexpr size_t min_question_wire_bytes = 5;
    constexpr size_t min_rr_wire_bytes = 12;
    if (expected_qd_count > buf.size() / min_question_wire_bytes)
    {
      log::error(
          logcat, "invalid dns question count {} for {}B buffer", expected_qd_count, buf.size());
      return false;
    }
    questions.clear();
    questions.reserve(expected_qd_count);
    for (size_t i = 0; i < expected_qd_count; ++i)
    {
      auto& qd = questions.emplace_back();
      if (!qd.Decode(buf))
      {
        log::error(logcat, "failed to decode question");
        return false;
      }
      log::debug(logcat, "question: {}", qd);
    }
    if (expected_an_count > buf.size() / min_rr_wire_bytes)
    {
      log::debug(
          logcat, "invalid dns answer count {} for {}B buffer", expected_an_count, buf.size());
      return false;
    }
    answers.clear();
    answers.reserve(expected_an_count);
    for (size_t i = 0; i < expected_an_count; ++i)
    {
      auto& an = answers.emplace_back();
      if (not an.Decode(buf))
      {
        log::debug(logcat, "failed to decode answer");
        return false;
      }
    }
    return true;
  }

  OwnedBuffer
  Message::ToBuffer() const
  {
    constexpr size_t max_dns_msg_size = 65535;
    size_t cap = 1500;
    while (true)
    {
      std::vector<byte_t> tmp(cap);
      auto storage = std::span<byte_t>{tmp};
      auto buf = storage;
      if (Encode(buf))
        return OwnedBuffer{llarp::span_consumed(storage, buf)};
      if (cap >= max_dns_msg_size)
        throw std::runtime_error("cannot encode dns message");
      cap = std::min(cap * 2, max_dns_msg_size);
    }
  }

  void
  Message::AddServFail(RR_TTL_t)
  {
    if (questions.size())
    {
      answers.clear();
      authorities.clear();
      additional.clear();
      hdr_fields |= flags_RCODEServFail;
      // authorative response with recursion available
      hdr_fields |= flags_QR | flags_AA | flags_RA;
      // don't allow recursion on this request
      hdr_fields &= ~flags_RD;
    }
  }

  static constexpr uint16_t
  reply_flags(uint16_t setbits)
  {
    return setbits | flags_QR | flags_AA | flags_RA;
  }

  void
  Message::AddINReply(llarp::huint128_t ip, bool isV6, RR_TTL_t ttl)
  {
    if (questions.size())
    {
      hdr_fields = reply_flags(hdr_fields);
      ResourceRecord rec;
      rec.rr_name = questions[0].qname;
      rec.rr_class = qClassIN;
      rec.ttl = ttl;
      if (isV6)
      {
        rec.rr_type = qTypeAAAA;
        rec.rData.resize(16);
        const auto addr = net::HUIntToIn6(ip);
        std::ranges::copy(addr.s6_addr, rec.rData.begin());
      }
      else
      {
        const auto addr = net::ToHost(net::TruncateV6(net::ToNet(ip)));
        rec.rr_type = qTypeA;
        rec.rData.resize(4);
        llarp::write_host_as_big(addr.h, rec.rData.data());
      }
      answers.emplace_back(std::move(rec));
    }
  }

  void
  Message::AddAReply(std::string name, RR_TTL_t ttl)
  {
    if (questions.size())
    {
      hdr_fields = reply_flags(hdr_fields);

      const auto& question = questions[0];
      answers.emplace_back();
      auto& rec = answers.back();
      rec.rr_name = question.qname;
      rec.rr_type = question.qtype;
      rec.rr_class = qClassIN;
      rec.ttl = ttl;
      std::array<byte_t, 512> tmp = {{0}};
      auto buf_storage = std::span<byte_t>(tmp);
      auto buf = buf_storage;
      if (EncodeNameTo(buf, name))
      {
        buf = llarp::span_consumed(buf_storage, buf);
        rec.rData.resize(buf.size());
        memcpy(rec.rData.data(), buf.data(), buf.size());
      }
    }
  }

  void
  Message::AddNSReply(std::string name, RR_TTL_t ttl)
  {
    if (not questions.empty())
    {
      hdr_fields = reply_flags(hdr_fields);

      const auto& question = questions[0];
      answers.emplace_back();
      auto& rec = answers.back();
      rec.rr_name = question.qname;
      rec.rr_type = qTypeNS;
      rec.rr_class = qClassIN;
      rec.ttl = ttl;
      std::array<byte_t, 512> tmp = {{0}};
      auto buf_storage = std::span<byte_t>(tmp);
      auto buf = buf_storage;
      if (EncodeNameTo(buf, name))
      {
        buf = llarp::span_consumed(buf_storage, buf);
        rec.rData.resize(buf.size());
        memcpy(rec.rData.data(), buf.data(), buf.size());
      }
    }
  }

  void
  Message::AddCNAMEReply(std::string name, RR_TTL_t ttl)
  {
    if (questions.size())
    {
      hdr_fields = reply_flags(hdr_fields);

      const auto& question = questions[0];
      answers.emplace_back();
      auto& rec = answers.back();
      rec.rr_name = question.qname;
      rec.rr_type = qTypeCNAME;
      rec.rr_class = qClassIN;
      rec.ttl = ttl;
      std::array<byte_t, 512> tmp = {{0}};
      auto buf_storage = std::span<byte_t>(tmp);
      auto buf = buf_storage;
      if (EncodeNameTo(buf, name))
      {
        buf = llarp::span_consumed(buf_storage, buf);
        rec.rData.resize(buf.size());
        memcpy(rec.rData.data(), buf.data(), buf.size());
      }
    }
  }

  void
  Message::AddMXReply(std::string name, uint16_t priority, RR_TTL_t ttl)
  {
    if (questions.size())
    {
      hdr_fields = reply_flags(hdr_fields);

      const auto& question = questions[0];
      answers.emplace_back();
      auto& rec = answers.back();
      rec.rr_name = question.qname;
      rec.rr_type = qTypeMX;
      rec.rr_class = qClassIN;
      rec.ttl = ttl;
      std::array<byte_t, 512> tmp = {{0}};
      auto buf_storage = std::span<byte_t>(tmp);
      auto buf = buf_storage;
      llarp::span_put_uint16(buf, priority);
      if (EncodeNameTo(buf, name))
      {
        buf = llarp::span_consumed(buf_storage, buf);
        rec.rData.resize(buf.size());
        memcpy(rec.rData.data(), buf.data(), buf.size());
      }
    }
  }

  void
  Message::AddSRVReply(std::vector<SRVData> records, RR_TTL_t ttl)
  {
    if (questions.empty())
      return;
    hdr_fields = reply_flags(hdr_fields);

    const auto& question = questions[0];

    for (const auto& srv : records)
    {
      if (not srv.IsValid())
      {
        AddNXReply();
        return;
      }

      answers.emplace_back();
      auto& rec = answers.back();
      rec.rr_name = question.qname;
      rec.rr_type = qTypeSRV;
      rec.rr_class = qClassIN;
      rec.ttl = ttl;

      std::array<byte_t, 512> tmp = {{0}};
      auto buf_storage = std::span<byte_t>(tmp);
      auto buf = buf_storage;

      llarp::span_put_uint16(buf, srv.priority);
      llarp::span_put_uint16(buf, srv.weight);
      llarp::span_put_uint16(buf, srv.port);

      std::string target;
      if (srv.target == "")
      {
        // get location of second dot (after service.proto) in qname
        const size_t first_dot = question.qname.find('.');
        if (first_dot == std::string::npos)
        {
          AddNXReply();
          return;
        }
        const size_t second_dot = question.qname.find('.', first_dot + 1);
        if (second_dot == std::string::npos)
        {
          AddNXReply();
          return;
        }

        target = question.qname.substr(second_dot + 1);
      }
      else
      {
        target = srv.target;
      }

      if (not EncodeNameTo(buf, target))
      {
        AddNXReply();
        return;
      }

      buf = llarp::span_consumed(buf_storage, buf);
      rec.rData.resize(buf.size());
      memcpy(rec.rData.data(), buf.data(), buf.size());
    }
  }

  void
  Message::AddTXTReply(std::string str, RR_TTL_t ttl)
  {
    if (questions.empty())
      return;
    auto& rec = answers.emplace_back();
    rec.rr_name = questions[0].qname;
    rec.rr_class = qClassIN;
    rec.rr_type = qTypeTXT;
    rec.ttl = ttl;
    std::array<byte_t, 1024> tmp{};
    auto buf_storage = std::span<byte_t>(tmp);
    auto buf = buf_storage;
    while (not str.empty())
    {
      const auto left = std::min(str.size(), size_t{255});
      if (buf.size() < 1 + left)
        throw std::length_error("text record too big");
      const auto sub = str.substr(0, left);
      const uint8_t byte = static_cast<uint8_t>(left);
      buf[0] = byte;
      buf = buf.subspan(1);
      if (not llarp::span_write(buf, sub.begin(), sub.end()))
        throw std::length_error("text record too big");
      str = str.substr(left);
    }
    buf = llarp::span_consumed(buf_storage, buf);
    rec.rData.resize(buf.size());
    std::ranges::copy(buf, rec.rData.data());
  }

  void
  Message::AddNXReply(RR_TTL_t)
  {
    if (questions.size())
    {
      answers.clear();
      authorities.clear();
      additional.clear();

      // authorative response with recursion available
      hdr_fields = reply_flags(hdr_fields);
      // don't allow recursion on this request
      hdr_fields &= ~flags_RD;
      hdr_fields |= flags_RCODENameError;
    }
  }

  std::string
  Message::ToString() const
  {
    return fmt::format(
        "[DNSMessage id={:x} fields={:x} questions={{{}}} answers={{{}}} authorities={{{}}} "
        "additional={{{}}}]",
        hdr_id,
        hdr_fields,
        fmt::format("{}", fmt::join(questions, ",")),
        fmt::format("{}", fmt::join(answers, ",")),
        fmt::format("{}", fmt::join(authorities, ",")),
        fmt::format("{}", fmt::join(additional, ",")));
  }

  std::optional<Message>
  MaybeParseDNSMessage(std::span<const byte_t> buf)
  {
    std::vector<byte_t> scratch(buf.begin(), buf.end());
    std::span<byte_t> view{scratch};
    MessageHeader hdr{};
    if (not hdr.Decode(view))
      return std::nullopt;

    Message msg{hdr};
    if (not msg.Decode(view))
      return std::nullopt;
    return msg;
  }

  bool
  MessageHeader::operator==(const MessageHeader& other) const
  {
    return id == other.id && fields == other.fields && qd_count == other.qd_count
        && an_count == other.an_count && ns_count == other.ns_count && ar_count == other.ar_count;
  }
}  // namespace llarp::dns
