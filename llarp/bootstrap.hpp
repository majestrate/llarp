#pragma once

#include "router_contact.hpp"
#include <set>
#include <unordered_map>

namespace llarp
{
  struct BootstrapList final : public std::set<RouterContact>
  {
    bool
    BDecode(std::span<const byte_t>& buf);

    bool
    BEncode(std::span<byte_t>& buf) const;

    template <typename fspath_t>
    void
    AddFromFile(const fspath_t& fpath);

    void
    Clear();
  };

  std::unordered_map<std::string, BootstrapList>
  load_bootstrap_fallbacks();

}  // namespace llarp
