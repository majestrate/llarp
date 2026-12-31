#pragma once

#include <llarp/constants/link_layer.hpp>
#include <llarp/util/types.hpp>

#include <cstddef>
#include <span>
#include <vector>

namespace llarp
{
  /// Dynamically sized relay ciphertext payload bounded by MaxSize so moving
  /// RelayUpstreamMessage / RelayDownstreamMessage across worker and gather queues
  /// is an O(1) vector move instead of copying an inline 8 KiB Encrypted<> buffer.
  struct RelayPayload
  {
    static constexpr size_t MaxSize = MAX_LINK_MSG_SIZE - 128;

    RelayPayload() = default;
    RelayPayload(const RelayPayload&);
    RelayPayload(RelayPayload&&) noexcept;
    RelayPayload&
    operator=(const RelayPayload&);
    RelayPayload&
    operator=(RelayPayload&&) noexcept;
    ~RelayPayload();

    RelayPayload&
    operator=(std::span<const byte_t> buf);

    RelayPayload&
    operator=(std::vector<byte_t>&& buf) noexcept;

    std::vector<byte_t>
    TakeBuffer() noexcept;

    void
    Clear() noexcept;

    byte_t*
    data() noexcept;

    const byte_t*
    data() const noexcept;

    size_t
    size() const noexcept;

    bool
    empty() const noexcept;

    byte_t*
    begin() noexcept;

    byte_t*
    end() noexcept;

    const byte_t*
    begin() const noexcept;

    const byte_t*
    end() const noexcept;

    std::span<byte_t>
    Buffer() noexcept;

    bool
    operator==(const RelayPayload& other) const = default;

   private:
    std::vector<byte_t> _buf;
  };
}  // namespace llarp
