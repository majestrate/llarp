#include <llarp/util/aligned.hpp>

namespace llarp
{
  void
  Randomize(std::span<byte_t> buf)
  {
    if (buf.empty())
      return;
    ::randombytes(buf.data(), buf.size());
  }
}  // namespace llarp
