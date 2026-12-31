#include <llarp/util/alloc.h>
#include <llarp/crypto/keyfile.hpp>
#include <llarp/encoding/bt_serialize.hpp>
#include <llarp/util/file.hpp>
#include <llarp/util/logging.hpp>
#include <llarp/util/mem.hpp>

#include <sodium/utils.h>

#include <algorithm>
#include <array>
#include <span>
#include <string>

namespace llarp
{
  namespace
  {
    auto logcat = log::Cat("cryptography");

    struct StringWipe
    {
      std::string& str;
      ~StringWipe()
      {
        if (not str.empty())
          ::sodium_memzero(str.data(), str.size());
      }
    };
  }  // namespace

  bool
  LoadKeyFromFile(SecretKey& key, const fs::path& fname)
  {
    size_t sz = 0;
    std::array<byte_t, 128> tmp{};
    MemWipe wipe{&tmp};
    try
    {
      sz = util::slurp_file(fname, tmp.data(), tmp.size());
    }
    catch (const std::exception&)
    {
      return false;
    }

    if (sz == key.size())
    {
      std::ranges::copy(std::span<const byte_t>{tmp.data(), sz}, key.begin());
    }
    else
    {
      try
      {
        auto in = std::span<const byte_t>{tmp.data(), sz};
        std::span<const byte_t> decoded{};
        detail::bt_deserialize<std::span<const byte_t>>{}(in, decoded);
        if (decoded.size() != key.size())
          return false;
        std::ranges::copy(decoded, key.begin());
      }
      catch (const std::exception&)
      {
        return false;
      }
    }
    if (const auto ec = util::EnsurePrivateFile(fname))
      log::warning(logcat, "failed to tighten permissions on {}: {}", fname, ec.message());
    return true;
  }

  bool
  SaveKeyToFile(const SecretKey& key, const fs::path& fname)
  {
    try
    {
      std::string encoded = bt_serialize(key.ToView());
      StringWipe wipe{encoded};
      if (util::EnsurePrivateFile(fname))
        return false;
      util::dump_file(fname, encoded);
      if (util::EnsurePrivateFile(fname))
        return false;
    }
    catch (const std::exception&)
    {
      return false;
    }
    return true;
  }

  bool
  LoadKeyFromFile(IdentitySecret& key, const fs::path& fname)
  {
    std::array<byte_t, IdentitySecret::SIZE> buf{};
    MemWipe wipe{&buf};
    size_t sz = 0;
    try
    {
      sz = util::slurp_file(fname, buf.data(), buf.size());
    }
    catch (const std::exception& e)
    {
      log::error(logcat, "failed to load service node seed: {}", e.what());
      return false;
    }
    if (sz != IdentitySecret::SIZE)
    {
      log::error(logcat, "service node seed size invalid: {} != {}", sz, IdentitySecret::SIZE);
      return false;
    }
    std::ranges::copy(buf, key.begin());
    return true;
  }
}  // namespace llarp
