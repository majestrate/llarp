#pragma once

#include <llarp/crypto/types.hpp>
#include <llarp/util/fs.hpp>

namespace llarp
{
  bool
  LoadKeyFromFile(SecretKey& key, const fs::path& fname);

  bool
  SaveKeyToFile(const SecretKey& key, const fs::path& fname);

  bool
  LoadKeyFromFile(IdentitySecret& key, const fs::path& fname);
}  // namespace llarp
