#include <llarp/dht/txowner.hpp>

#include <cstring>
#include <tuple>

namespace llarp::dht
{
  TXOwner::TXOwner(const Key_t& k, uint64_t id) : node(k), txid(id)
  {}

  bool
  TXOwner::operator==(const TXOwner& other) const
  {
    return std::tie(txid, node) == std::tie(other.txid, other.node);
  }

  bool
  TXOwner::operator<(const TXOwner& other) const
  {
    return std::tie(txid, node) < std::tie(other.txid, other.node);
  }
}  // namespace llarp::dht

namespace std
{
  std::size_t
  hash<llarp::dht::TXOwner>::operator()(const llarp::dht::TXOwner& o) const noexcept
  {
    std::size_t sz2;
    std::memcpy(&sz2, o.node.data(), sizeof(std::size_t));
    return o.txid ^ (sz2 << 1);
  }
}  // namespace std
