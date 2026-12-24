#include <llarp/util/thread/queue.hpp>

namespace llarp::thread
{
  size_t
  ShardForPointer(const void* ptr, size_t num_shards) noexcept
  {
    if (num_shards <= 1)
      return 0;
    if constexpr (sizeof(uintptr_t) <= 4)
    {
      auto h = static_cast<uint32_t>(reinterpret_cast<uintptr_t>(ptr));
      h ^= h >> 16u;
      h *= 0x85ebca6bU;
      h ^= h >> 13u;
      h *= 0xc2b2ae35U;
      h ^= h >> 16u;
      return static_cast<size_t>(h % num_shards);
    }
    else
    {
      auto h = static_cast<uint64_t>(reinterpret_cast<uintptr_t>(ptr));
      h ^= h >> 33u;
      h *= 0xff51afd7ed558ccdULL;
      h ^= h >> 33u;
      h *= 0xc4ceb9fe1a85ec53ULL;
      h ^= h >> 33u;
      return static_cast<size_t>(h % num_shards);
    }
  }
}  // namespace llarp::thread
