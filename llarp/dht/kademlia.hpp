#pragma once

#include <llarp/dht/key.hpp>
#include <llarp/router_contact.hpp>

namespace llarp::dht
{
  struct XorMetric
  {
    const Key_t us;

    XorMetric(const Key_t& ourKey);

    bool
    operator()(const Key_t& left, const Key_t& right) const;

    bool
    operator()(const RouterContact& left, const RouterContact& right) const;
  };
}  // namespace llarp::dht
