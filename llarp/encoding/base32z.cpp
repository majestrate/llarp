#include <llarp/encoding/base32z.hpp>

namespace llarp
{
  std::string
  to_base32z(std::string_view s)
  {
    return to_base32z<>(s);
  }

  std::string
  from_base32z(std::string_view s)
  {
    return from_base32z<>(s);
  }
}  // namespace llarp
