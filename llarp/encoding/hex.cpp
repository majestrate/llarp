#include <llarp/encoding/hex.hpp>

namespace llarp
{
  std::string
  to_hex(std::span<const byte_t> s)
  {
    return to_hex(s.begin(), s.end());
  }

  std::string
  from_hex(std::span<const byte_t> s)
  {
    return from_hex(s.begin(), s.end());
  }
}  // namespace llarp
