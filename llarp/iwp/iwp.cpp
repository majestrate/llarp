#include <llarp/util/alloc.h>
#include <llarp/iwp/iwp.hpp>
#include <llarp/iwp/linklayer.hpp>
#include <memory>
#include <llarp/router/abstractrouter.hpp>

namespace llarp::iwp
{
  LinkLayer_ptr
  NewInboundLink(
      std::shared_ptr<KeyManager> keyManager,
      std::shared_ptr<EventLoop> loop,
      ILinkEventHandler& events,
      runtime::Actor& worker)
  {
    return std::make_shared<LinkLayer>(keyManager, loop, events, worker, true);
  }

  LinkLayer_ptr
  NewOutboundLink(
      std::shared_ptr<KeyManager> keyManager,
      std::shared_ptr<EventLoop> loop,
      ILinkEventHandler& events,
      runtime::Actor& worker)
  {
    return std::make_shared<LinkLayer>(keyManager, loop, events, worker, false);
  }
}  // namespace llarp::iwp
