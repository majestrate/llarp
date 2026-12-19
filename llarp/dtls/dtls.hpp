#pragma once

#include <llarp/link/server.hpp>
#include "linklayer.hpp"
#include <memory>
#include <llarp/config/key_manager.hpp>

namespace llarp::dtls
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
}  // namespace llarp::dtls
