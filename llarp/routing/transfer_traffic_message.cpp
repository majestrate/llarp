#include <llarp/util/alloc.h>
#include <llarp/routing/transfer_traffic_message.hpp>

#include <llarp/routing/handler.hpp>

#include <llarp/encoding/endian.hpp>

namespace llarp::routing
{
  bool
  TransferTrafficMessage::PutBuffer(std::span<const byte_t> buf, uint64_t counter)
  {
    if (buf.size() > MaxExitMTU)
      return false;
    X.emplace_back(buf.size() + 8);
    byte_t* ptr = X.back().data();
    llarp::write_host_as_big(counter, ptr);
    ptr += 8;
    if (not buf.empty())
      memcpy(ptr, buf.data(), buf.size());
    // 8 bytes encoding overhead and 8 bytes counter
    _size += buf.size() + 16;
    return true;
  }

  runtime::Task<bool>
  TransferTrafficMessage::HandleMessage(IMessageHandler* h, AbstractRouter* r) const
  {
    co_return co_await h->HandleTransferTrafficMessage(*this, r);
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
