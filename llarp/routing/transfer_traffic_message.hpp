#pragma once

#include <llarp/crypto/encrypted.hpp>
#include <llarp/routing/message.hpp>
#include <llarp/service/protocol_type.hpp>

#include <vector>

namespace llarp::routing
{
  constexpr size_t ExitPadSize = 512 - 48;
  constexpr size_t MaxExitMTU = 1500;
  constexpr size_t ExitOverhead = sizeof(uint64_t);
  struct TransferTrafficMessage final : public IMessage
  {
    static constexpr size_t MaxEntrySize = MaxExitMTU + ExitOverhead;
    std::vector<std::vector<byte_t>> X;
    service::ProtocolType protocol = service::ProtocolType::TrafficV4;
    size_t _size = 0;

    TransferTrafficMessage() = default;
    TransferTrafficMessage(const TransferTrafficMessage&);
    TransferTrafficMessage(TransferTrafficMessage&&) noexcept;
    TransferTrafficMessage&
    operator=(const TransferTrafficMessage&);
    TransferTrafficMessage&
    operator=(TransferTrafficMessage&&) noexcept;
    ~TransferTrafficMessage() override;

    void
    Clear() override;

    size_t
    Size() const;

    /// append buffer to X
    bool
    PutBuffer(std::span<const byte_t> buf, uint64_t counter);

    /// append owned buffer to X, reusing its capacity in-place when possible
    bool
    PutBuffer(std::vector<byte_t>&& buf, uint64_t counter);

    runtime::Task<bool>
    HandleMessage(IMessageHandler* h, AbstractRouter* r) override;
  };
}  // namespace llarp::routing
