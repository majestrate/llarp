#include <llarp/routing/message_header.hpp>

namespace llarp::routing
{
  bool
  MessageHeader::operator<(const MessageHeader& other) const noexcept
  {
    return S < other.S;
  }

  size_t
  MessageHeader::header_overhead() const noexcept
  {
    return overhead_for(from) + overhead_for(version) + overhead_for(S);
  }
}  // namespace llarp::routing
