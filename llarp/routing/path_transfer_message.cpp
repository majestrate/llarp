#include <llarp/util/alloc.h>
#include <llarp/routing/path_transfer_message.hpp>

#include <llarp/routing/handler.hpp>
#include <llarp/util/buffer.hpp>

namespace llarp::routing
{
  runtime::Task<bool>
  PathTransferMessage::HandleMessage(IMessageHandler* h, AbstractRouter* r) const
  {
    co_return co_await h->HandlePathTransferMessage(*this, r);
  }

  size_t
  PathTransferMessage::overhead() const noexcept
  {
    return IMessage::overhead() + overhead_for(P) + overhead_for(T) + overhead_for(Y);
  }

}  // namespace llarp::routing
