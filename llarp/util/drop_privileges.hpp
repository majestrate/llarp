#pragma once

#include <string_view>

namespace llarp
{
  /// Drop root privileges to the given user/group. Empty names leave that id unchanged.
  /// No-op when the process is not privileged or when both names are empty.
  bool
  DropPrivileges(std::string_view user, std::string_view group);
}  // namespace llarp
