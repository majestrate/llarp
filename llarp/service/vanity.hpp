
#ifndef LLARP_SERVICE_VANITY_HPP
#define LLARP_SERVICE_VANITY_HPP

#include <llarp/util/aligned.hpp>

namespace llarp::service
{
  /// hidden service address

  using VanityNonce = AlignedBuffer<16>;
}  // namespace llarp::service
#endif
