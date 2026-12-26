#include <llarp/encoding/base32z.hpp>

namespace llarp
{
  std::string
  to_base32z(std::span<const byte_t> s)
  {
    return to_base32z(s.begin(), s.end());
  }

  std::string
  from_base32z(std::span<const byte_t> s)
  {
    return from_base32z(s.begin(), s.end());
  }
}  // namespace llarp
