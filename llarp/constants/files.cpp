#include <llarp/constants/files.hpp>

#include <pwd.h>
#include <stdlib.h>
#include <unistd.h>

namespace llarp
{
  const fs::path our_rc_filename = "self.signed";
  const fs::path our_identity_filename = "identity.key";
  const fs::path our_enc_key_filename = "encryption.key";
  const fs::path our_transport_key_filename = "transport.key";
  const fs::path nodedb_dirname = "nodedb";

  fs::path
  GetDefaultDataDir()
  {
    fs::path datadir{"/var/lib/llarpd"};
    if (auto uid = geteuid())
    {
      if (auto* pw = getpwuid(uid))
      {
        datadir = fs::path{pw->pw_dir} / ".llarpd";
      }
    }
    return datadir;
  }

  fs::path
  GetDefaultConfigFilename()
  {
    return "llarpd.ini";
  }

  fs::path
  GetDefaultConfigPath()
  {
    return GetDefaultDataDir() / GetDefaultConfigFilename();
  }

  fs::path
  GetDefaultBootstrap()
  {
    return GetDefaultDataDir() / "bootstrap.signed";
  }
}  // namespace llarp
