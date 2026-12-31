#pragma once

#include <llarp/dht/key.hpp>

namespace llarp
{
  struct RouterContact;
}  // namespace llarp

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
