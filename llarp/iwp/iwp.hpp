#pragma once

#include <llarp/link/server.hpp>
#include <llarp/iwp/linklayer.hpp>
#include <memory>

namespace llarp
{
  struct KeyManager;
}  // namespace llarp

namespace llarp::iwp
{
  LinkLayer_ptr
  NewInboundLink(
      std::shared_ptr<KeyManager> keyManager,
      std::shared_ptr<EventLoop> loop,
      ILinkEventHandler& events,
      runtime::Actor& worker);

  LinkLayer_ptr
  NewOutboundLink(
      std::shared_ptr<KeyManager> keyManager,
      std::shared_ptr<EventLoop> loop,
      ILinkEventHandler& events,
      runtime::Actor& worker);

}  // namespace llarp::iwp
