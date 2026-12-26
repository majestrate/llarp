#include <llarp/util/drop_privileges.hpp>

#include <llarp/util/logging.hpp>

#ifndef _WIN32
#include <grp.h>
#include <pwd.h>
#include <unistd.h>
#endif

namespace llarp
{
  static auto logcat = log::Cat("privdrop");

  bool
  DropPrivileges(std::string_view user, std::string_view group)
  {
    if (user.empty() and group.empty())
      return true;

#ifdef _WIN32
    log::warning(logcat, "privilege drop is not supported on this platform");
    return true;
#else
    if (geteuid() != 0)
    {
      log::info(logcat, "not running as root; skipping privilege drop");
      return true;
    }

    uid_t uid = getuid();
    gid_t gid = getgid();
    const char* username = nullptr;

    if (not user.empty())
    {
      const std::string user_name{user};
      auto* pw = getpwnam(user_name.c_str());
      if (pw == nullptr)
      {
        log::error(logcat, "unknown user '{}'", user);
        return false;
      }
      uid = pw->pw_uid;
      gid = pw->pw_gid;
      username = pw->pw_name;
    }

    if (not group.empty())
    {
      const std::string group_name{group};
      auto* gr = getgrnam(group_name.c_str());
      if (gr == nullptr)
      {
        log::error(logcat, "unknown group '{}'", group);
        return false;
      }
      gid = gr->gr_gid;
    }

    if (setgid(gid) != 0)
    {
      log::error(logcat, "failed to drop group privileges");
      return false;
    }

    if (username != nullptr and initgroups(username, static_cast<int>(gid)) != 0)
    {
      log::error(logcat, "failed to set supplementary groups for '{}'", user);
      return false;
    }

    if (not user.empty() and setuid(uid) != 0)
    {
      log::error(logcat, "failed to drop user privileges");
      return false;
    }

    if (geteuid() == 0 or getuid() == 0)
    {
      log::error(logcat, "privilege drop failed; process is still root");
      return false;
    }

    log::info(logcat, "dropped privileges to uid={} gid={}", geteuid(), getegid());
    return true;
#endif
  }
}  // namespace llarp
