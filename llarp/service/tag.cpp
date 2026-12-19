#include <llarp/util/alloc.h>
#include "tag.hpp"

namespace llarp::service
{
  std::string
  Tag::ToString() const
  {
    return std::string(begin(), end());
  }
}  // namespace llarp::service
