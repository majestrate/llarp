#include <llarp/util/alloc.h>
#include <llarp/messages/relay_payload.hpp>

#include <llarp/util/mem.hpp>

#include <utility>

namespace llarp
{
  RelayPayload::RelayPayload(const RelayPayload&) = default;
  RelayPayload::RelayPayload(RelayPayload&&) noexcept = default;
  RelayPayload&
  RelayPayload::operator=(const RelayPayload&) = default;
  RelayPayload&
  RelayPayload::operator=(RelayPayload&&) noexcept = default;
  RelayPayload::~RelayPayload() = default;

  RelayPayload&
  RelayPayload::operator=(std::span<const byte_t> buf)
  {
    if (buf.size() <= MaxSize)
      _buf.assign(buf.begin(), buf.end());
    else
      _buf.clear();
    return *this;
  }

  RelayPayload&
  RelayPayload::operator=(std::vector<byte_t>&& buf) noexcept
  {
    if (buf.size() <= MaxSize)
      _buf = std::move(buf);
    else
      _buf.clear();
    return *this;
  }

  std::vector<byte_t>
  RelayPayload::TakeBuffer() noexcept
  {
    return std::exchange(_buf, {});
  }

  void
  RelayPayload::Clear() noexcept
  {
    if (not _buf.empty())
    {
      llarp::Zero(_buf);
      _buf.clear();
    }
  }

  byte_t*
  RelayPayload::data() noexcept
  {
    return _buf.data();
  }

  const byte_t*
  RelayPayload::data() const noexcept
  {
    return _buf.data();
  }

  size_t
  RelayPayload::size() const noexcept
  {
    return _buf.size();
  }

  bool
  RelayPayload::empty() const noexcept
  {
    return _buf.empty();
  }

  byte_t*
  RelayPayload::begin() noexcept
  {
    return _buf.data();
  }

  byte_t*
  RelayPayload::end() noexcept
  {
    return _buf.data() + _buf.size();
  }

  const byte_t*
  RelayPayload::begin() const noexcept
  {
    return _buf.data();
  }

  const byte_t*
  RelayPayload::end() const noexcept
  {
    return _buf.data() + _buf.size();
  }

  std::span<byte_t>
  RelayPayload::Buffer() noexcept
  {
    return _buf;
  }
}  // namespace llarp
