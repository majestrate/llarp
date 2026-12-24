#include <llarp/dht/node.hpp>

namespace llarp::dht
{
  RCNode::RCNode()
  {
    ID.Zero();
  }

  RCNode::RCNode(const RouterContact& other) : rc(other), ID(other.pubkey)
  {}

  bool
  RCNode::operator<(const RCNode& other) const
  {
    return rc.last_updated < other.rc.last_updated;
  }

  ISNode::ISNode()
  {
    ID.Zero();
  }

  ISNode::ISNode(service::EncryptedIntroSet other) : introset(std::move(other))
  {
    ID = Key_t(introset.derivedSigningKey.as_array());
  }

  bool
  ISNode::operator<(const ISNode& other) const
  {
    return introset.signedAt < other.introset.signedAt;
  }
}  // namespace llarp::dht
