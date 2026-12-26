#include <llarp/util/alloc.h>
#include <llarp/util/mem.h>

#include <sodium/utils.h>

namespace llarp
{
  void
  Zero(void* ptr, size_t sz)
  {
    auto* p = (uint8_t*)ptr;
    while (sz--)
    {
      *p = 0;
      ++p;
    }
  }
}  // namespace llarp

bool
llarp_eq(const void* a, const void* b, size_t sz)
{
  return ::sodium_memcmp(a, b, sz) == 0;
}
