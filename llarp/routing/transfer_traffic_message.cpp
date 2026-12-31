#include <llarp/util/alloc.h>
#include <llarp/routing/transfer_traffic_message.hpp>

#include <llarp/routing/handler.hpp>

#include <llarp/encoding/endian.hpp>

namespace llarp::routing
{
  TransferTrafficMessage::TransferTrafficMessage(const TransferTrafficMessage&) = default;
  TransferTrafficMessage::TransferTrafficMessage(TransferTrafficMessage&&) noexcept = default;
  TransferTrafficMessage&
  TransferTrafficMessage::operator=(const TransferTrafficMessage&) = default;
  TransferTrafficMessage&
  TransferTrafficMessage::operator=(TransferTrafficMessage&&) noexcept = default;
  TransferTrafficMessage::~TransferTrafficMessage() = default;

  bool
  TransferTrafficMessage::PutBuffer(std::span<const byte_t> buf, uint64_t counter)
  {
    if (buf.size() > MaxExitMTU)
      return false;
    std::array<byte_t, ExitOverhead> hdr;
    llarp::write_host_as_big(counter, hdr.data());
    auto& entry = X.emplace_back();
    entry.reserve(buf.size() + ExitOverhead);
    entry.insert(entry.end(), hdr.begin(), hdr.end());
    if (not buf.empty())
      entry.insert(entry.end(), buf.begin(), buf.end());
    // 8 bytes encoding overhead and 8 bytes counter
    _size += buf.size() + 16;
    return true;
  }

  bool
  TransferTrafficMessage::PutBuffer(std::vector<byte_t>&& buf, uint64_t counter)
  {
    if (buf.size() > MaxExitMTU)
      return false;
    const size_t payload_sz = buf.size();
    if (buf.capacity() >= payload_sz + ExitOverhead)
    {
      buf.resize(payload_sz + ExitOverhead);
      if (payload_sz > 0)
        std::memmove(buf.data() + ExitOverhead, buf.data(), payload_sz);
      llarp::write_host_as_big(counter, buf.data());
      X.emplace_back(std::move(buf));
    }
    else
    {
      std::array<byte_t, ExitOverhead> hdr;
      llarp::write_host_as_big(counter, hdr.data());
      auto& entry = X.emplace_back();
      entry.reserve(payload_sz + ExitOverhead);
      entry.insert(entry.end(), hdr.begin(), hdr.end());
      if (payload_sz > 0)
        entry.insert(entry.end(), buf.begin(), buf.end());
    }
    // 8 bytes encoding overhead and 8 bytes counter
    _size += payload_sz + 16;
    return true;
  }

  runtime::Task<bool>
  TransferTrafficMessage::HandleMessage(IMessageHandler* h, AbstractRouter* r)
  {
    return h->HandleTransferTrafficMessage(*this, r);
  }

  void
  TransferTrafficMessage::Clear()
  {
    X.clear();
    _size = 0;
    version = 0;
    protocol = service::ProtocolType::TrafficV4;
  }

  size_t
  TransferTrafficMessage::Size() const
  {
    return _size;
  }

}  // namespace llarp::routing
