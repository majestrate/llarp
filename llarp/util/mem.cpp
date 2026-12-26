#include <llarp/util/alloc.h>
#include <llarp/util/mem.h>

#include <sodium/utils.h>

namespace llarp
{
  void
  Zero(void* ptr, size_t sz)
  {
    if (ptr == nullptr or sz == 0)
      return;
    ::sodium_memzero(ptr, sz);
  }
}  // namespace llarp

bool
llarp_eq(const void* a, const void* b, size_t sz)
{
  bool result = true;
  const auto* a_ptr = (const uint8_t*)a;
  const auto* b_ptr = (const uint8_t*)b;
  while (sz--)
  {
    result &= a_ptr[sz] == b_ptr[sz];
  }
  return result;
}
