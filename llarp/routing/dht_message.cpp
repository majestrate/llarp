#include <llarp/util/alloc.h>
#include <llarp/routing/dht_message.hpp>

#include <llarp/router/abstractrouter.hpp>
#include <llarp/routing/handler.hpp>

namespace llarp::routing
{
  /// 'h' here is either TransitHop or Path.
  /// TransitHop chains to dht::Context::RelayRequestForPath and is where the
  /// end of a path handles a client's DHT message Path handles the message
  /// (e.g. dht::IMessage::HandleMessage()) in-place and is the case where a
  /// client receives a DHT message
  runtime::Task<bool>
  DHTMessage::HandleMessage(IMessageHandler* h, AbstractRouter* r) const
  {
    // set source as us
    const llarp::dht::Key_t us(r->pubkey());
    for (const auto& msg : M)
    {
      msg->From = us;
      msg->pathID = from;
      if (not co_await h->HandleDHTMessage(*msg, r))
        co_return false;
    }
    co_return true;
  }

  void
  DHTMessage::Clear()
  {
    M.clear();
    V = 0;
  }
}  // namespace llarp::routing
