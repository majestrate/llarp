#pragma once

#include <llarp/dht/key.hpp>
#include <cstdint>

namespace llarp::dht
{
  struct TXOwner
  {
    Key_t node{};
    uint64_t txid = 0;

    TXOwner() = default;
    TXOwner(const TXOwner&) = default;
    TXOwner(TXOwner&&) = default;

    TXOwner&
    operator=(const TXOwner&) = default;

    TXOwner(const Key_t& k, uint64_t id);

    bool
    operator==(const TXOwner& other) const;

    bool
    operator<(const TXOwner& other) const;
  };
}  // namespace llarp::dht

namespace std
{
  template <>
  struct hash<llarp::dht::TXOwner>
  {
    std::size_t
    operator()(const llarp::dht::TXOwner& o) const noexcept;
  };
}  // namespace std
