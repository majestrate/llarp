#pragma once

#include <llarp/constants/proto.hpp>
#include <llarp/crypto/types.hpp>
#include <llarp/path/path_types.hpp>

#include <iostream>

namespace llarp::service
{
  struct Introduction
  {
    RouterID router;
    PathID_t pathID;
    llarp_time_t latency = 0s;
    llarp_time_t expiresAt = 0s;
    uint64_t version = llarp::constants::proto_version;

    bool
    IsExpired(llarp_time_t now) const;

    bool
    ExpiresSoon(llarp_time_t now, llarp_time_t dlt = 30s) const;

    std::string
    ToString() const;

    void
    Clear();

    bool
    operator<(const Introduction& other) const;

    bool
    operator==(const Introduction& other) const;

    bool
    operator!=(const Introduction& other) const;
  };

  /// comparator for introset timestamp
  struct CompareIntroTimestamp
  {
    bool
    operator()(const Introduction& left, const Introduction& right) const;
  };
}  // namespace llarp::service

template <>
constexpr inline bool llarp::IsToStringFormattable<llarp::service::Introduction> = true;

namespace std
{
  template <>
  struct hash<llarp::service::Introduction>
  {
    size_t
    operator()(const llarp::service::Introduction& i) const
    {
      return std::hash<llarp::RouterID>{}(i.router) ^ std::hash<llarp::PathID_t>{}(i.pathID);
    }
  };
}  // namespace std
