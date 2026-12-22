#pragma once

#include <llarp/router_contact.hpp>
#include <set>
#include <unordered_map>

namespace llarp
{
  struct BootstrapList final : public std::set<RouterContact>
  {
    template <typename fspath_t>
    void
    AddFromFile(const fspath_t& fpath);

    void
    Clear();
  };

  std::unordered_map<std::string, BootstrapList>
  load_bootstrap_fallbacks();

}  // namespace llarp
