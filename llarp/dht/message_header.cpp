#include <llarp/dht/message_header.hpp>

namespace llarp::dht
{
  MessageHeader::MessageHeader(const Key_t& from) : From(from)
  {}
}  // namespace llarp::dht
