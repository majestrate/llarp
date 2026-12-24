#pragma once
#include <llarp/constants/platform.hpp>

#include <llarp/util/fs.hpp>

namespace llarp
{
  extern const fs::path our_rc_filename;
  extern const fs::path our_identity_filename;
  extern const fs::path our_enc_key_filename;
  extern const fs::path our_transport_key_filename;
  extern const fs::path nodedb_dirname;

  fs::path
  GetDefaultDataDir();

  fs::path
  GetDefaultConfigFilename();

  fs::path
  GetDefaultConfigPath();

  fs::path
  GetDefaultBootstrap();

}  // namespace llarp
