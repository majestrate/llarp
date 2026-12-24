#pragma once

#include <llarp/dht/key.hpp>
#include <llarp/router_contact.hpp>
#include <llarp/service/intro_set.hpp>
#include <utility>

namespace llarp::dht
{
  struct RCNode
  {
    RouterContact rc{};
    Key_t ID{};

    RCNode();

    RCNode(const RouterContact& other);

    bool
    operator<(const RCNode& other) const;
  };

  struct ISNode
  {
    service::EncryptedIntroSet introset{};

    Key_t ID{};

    ISNode();

    ISNode(service::EncryptedIntroSet other);

    bool
    operator<(const ISNode& other) const;
  };
}  // namespace llarp::dht
