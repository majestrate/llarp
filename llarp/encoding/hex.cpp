#include <llarp/encoding/hex.hpp>

namespace llarp
{
  std::string
  to_hex(std::string_view s)
  {
    return to_hex<>(s);
  }

  std::string
  from_hex(std::string_view s)
  {
    return from_hex<>(s);
  }
}  // namespace llarp
