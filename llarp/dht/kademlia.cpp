#include <llarp/dht/kademlia.hpp>

#include <llarp/router_contact.hpp>

namespace llarp::dht
{
  XorMetric::XorMetric(const Key_t& ourKey) : us(ourKey)
  {}

  bool
  XorMetric::operator()(const Key_t& left, const Key_t& right) const
  {
    return (us ^ left) < (us ^ right);
  }

  bool
  XorMetric::operator()(const RouterContact& left, const RouterContact& right) const
  {
    return (us ^ left.pubkey.as_array()) < (us ^ right.pubkey.as_array());
  }
}  // namespace llarp::dht
