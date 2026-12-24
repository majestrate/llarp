#include <llarp/serialize.hpp>

#include <llarp/crypto/types.hpp>
#include <llarp/encoding/bt_serialize.hpp>

#include <array>
#include <charconv>
#include <cstring>
#include <stdexcept>

namespace llarp::serialize
{
  void
  BEncode::encode(std::span<byte_t>& out, const SecretKey& key)
  {
    std::array<char, 24> len_buf{};
    const auto [ptr, ec] =
        std::to_chars(len_buf.data(), len_buf.data() + len_buf.size(), key.size());
    if (ec != std::errc{} or ptr == len_buf.data() + len_buf.size())
      throw std::length_error{"failed to encode secret key length"};
    *ptr = ':';
    const std::span<const byte_t> prefix{
        reinterpret_cast<const byte_t*>(len_buf.data()),
        static_cast<size_t>((ptr + 1) - len_buf.data())};
    if (out.size() < prefix.size() + key.size())
      throw std::length_error{"buffer too small to encode secret key"};
    std::memcpy(out.data(), prefix.data(), prefix.size());
    std::memcpy(out.data() + prefix.size(), key.data(), key.size());
    out = out.subspan(prefix.size() + key.size());
  }

  void
  BEncode::decode(std::span<const byte_t>& in, SecretKey& key)
  {
    std::span<const byte_t> bytes{};
    detail::bt_deserialize<std::span<const byte_t>>{}(in, bytes);
    load_fixed(key, bytes);
  }
}  // namespace llarp::serialize
