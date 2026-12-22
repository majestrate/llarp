#include <llarp/routing/message.hpp>
#include <llarp/serialize.hpp>

namespace llarp::routing
{
  size_t
  IMessage::total_size() const noexcept
  {
    std::array<byte_t, constants::routing_message_max_size> buffer;
    auto storage = std::span<byte_t>{buffer};
    auto buf = storage;
    try
    {
      serialize::Encode(buf, *this);
      return llarp::span_consumed(storage, buf).size();
    }
    catch (const std::exception&)
    {
      return 0;
    }
  }

  size_t
  IMessage::overhead() const noexcept
  {
    return overhead_for(from) + overhead_for(version) + overhead_for(S);
  }
}  // namespace llarp::routing
