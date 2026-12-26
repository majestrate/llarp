#include <llarp/util/alloc.h>
#include <llarp/config/key_manager.hpp>

#include <optional>
#include <system_error>
#include <llarp/util/logging.hpp>
#include <llarp/config/config.hpp>
#include <llarp/crypto/crypto.hpp>
#include <llarp/crypto/types.hpp>

namespace llarp
{
  static auto logcat = log::Cat("config");

  KeyManager::KeyManager() : m_initialized(false), m_needBackup(false)
  {}

  bool
  KeyManager::initialize(const llarp::Config& config, bool genIfAbsent, bool isSNode)
  {
    if (m_initialized)
      return false;

    if (not isSNode)
    {
      CryptoManager::instance()->identity_keygen(identityKey);
      CryptoManager::instance()->encryption_keygen(encryptionKey);
      CryptoManager::instance()->encryption_keygen(transportKey);
      return true;
    }

    const fs::path root = config.router.m_dataDir;

    auto isInsideRoot = [&](const fs::path& file) {
      std::error_code ec;
      const auto canonRoot = fs::weakly_canonical(fs::absolute(root, ec), ec);
      if (ec)
        return false;
      const auto canonFile = fs::weakly_canonical(fs::absolute(file, ec), ec);
      if (ec)
        return false;
      const auto rel = canonFile.lexically_relative(canonRoot);
      if (rel.empty())
        return false;
      const auto first = *rel.begin();
      return first != fs::path{".."};
    };

    // utility function to assign a path, using the specified config parameter if present and
    // falling back to root / defaultName if not. Paths must stay inside data-dir.
    auto deriveFile = [&](const std::string& defaultName,
                          const std::string& option) -> std::optional<fs::path> {
      fs::path file = option.empty() ? fs::path{defaultName} : fs::path{option};
      if (not file.is_absolute())
        file = root / file;
      file = file.lexically_normal();
      if (not isInsideRoot(file))
      {
        log::error(logcat, "key path {} escapes data-dir {}", file, root);
        return std::nullopt;
      }
      return file;
    };

    auto rcPath = deriveFile(our_rc_filename, config.router.m_routerContactFile);
    auto idKeyPath = deriveFile(our_identity_filename, config.router.m_identityKeyFile);
    auto encKeyPath = deriveFile(our_enc_key_filename, config.router.m_encryptionKeyFile);
    auto transportKeyPath =
        deriveFile(our_transport_key_filename, config.router.m_transportKeyFile);
    if (not rcPath or not idKeyPath or not encKeyPath or not transportKeyPath)
      return false;

    m_rcPath = std::move(*rcPath);
    m_idKeyPath = std::move(*idKeyPath);
    m_encKeyPath = std::move(*encKeyPath);
    m_transportKeyPath = std::move(*transportKeyPath);

    RouterContact rc;
    bool exists = rc.Read(m_rcPath);
    if (not exists and not genIfAbsent)
    {
      log::error(logcat, "Could not read RouterContact at path {}", m_rcPath);
      return false;
    }

    // we need to back up keys if our self.signed doesn't appear to have a
    // valid signature
    m_needBackup = (isSNode and not rc.VerifySignature());

    // if our RC file can't be verified, assume it is out of date (e.g. uses
    // older encryption) and needs to be regenerated. before doing so, backup
    // files that will be overwritten
    if (exists and m_needBackup)
    {
      if (!genIfAbsent)
      {
        log::error(logcat, "Our RouterContact {} is invalid or out of date", m_rcPath);
        return false;
      }
      else
      {
        log::warning(
            logcat,
            "Our RouterContact {} seems out of date, backing up and regenerating private keys",
            m_rcPath);

        if (!backupKeyFilesByMoving())
        {
          log::error(
              logcat,
              "Could not mv some key files, please ensure key files"
              " are backed up if needed and remove");
          return false;
        }
      }
    }

    // load identity key or create if needed
    auto identityKeygen = [](llarp::SecretKey& key) {
      // TODO: handle generating from service node seed
      llarp::CryptoManager::instance()->identity_keygen(key);
    };
    if (not loadOrCreateKey(m_idKeyPath, identityKey, identityKeygen))
      return false;

    // load encryption key
    auto encryptionKeygen = [](llarp::SecretKey& key) {
      llarp::CryptoManager::instance()->encryption_keygen(key);
    };
    if (not loadOrCreateKey(m_encKeyPath, encryptionKey, encryptionKeygen))
      return false;

    // TODO: transport key (currently done in LinkLayer)
    auto transportKeygen = [](llarp::SecretKey& key) {
      key.Zero();
      CryptoManager::instance()->encryption_keygen(key);
    };
    if (not loadOrCreateKey(m_transportKeyPath, transportKey, transportKeygen))
      return false;

    m_initialized = true;
    return true;
  }

  bool
  KeyManager::backupFileByMoving(const fs::path& filepath)
  {
    auto findFreeBackupFilename = [](const fs::path& filepath) {
      for (int i = 0; i < 9; i++)
      {
        std::string ext("." + std::to_string(i) + ".bak");
        fs::path newPath = filepath;
        newPath += ext;

        if (not fs::exists(newPath))
          return newPath;
      }
      return fs::path();
    };

    std::error_code ec;
    bool exists = fs::exists(filepath, ec);
    if (ec)
    {
      log::error(logcat, "Could not determine status of file {}: {}", filepath, ec.message());
      return false;
    }

    if (not exists)
    {
      log::info(logcat, "File {} doesn't exist; no backup needed", filepath);
      return true;
    }

    fs::path newFilepath = findFreeBackupFilename(filepath);
    if (newFilepath.empty())
    {
      log::warning(logcat, "Could not find an appropriate backup filename for {}", filepath);
      return false;
    }

    log::info(logcat, "Backing up (moving) key file {} to {}...", filepath, newFilepath);

    fs::rename(filepath, newFilepath, ec);
    if (ec)
    {
      log::error(logcat, "Failed to move key file {}", ec.message());
      return false;
    }

    return true;
  }

  bool
  KeyManager::backupKeyFilesByMoving() const
  {
    std::vector<fs::path> files = {m_rcPath, m_idKeyPath, m_encKeyPath, m_transportKeyPath};

    for (auto& filepath : files)
    {
      if (not backupFileByMoving(filepath))
        return false;
    }

    return true;
  }

  bool
  KeyManager::loadOrCreateKey(
      fs::path path, llarp::SecretKey& key, std::function<void(llarp::SecretKey& key)> keygen)
  {
    if (not fs::exists(path))
    {
      log::info(logcat, "Generating new key {}", path);
      keygen(key);

      if (!key.SaveToFile(path))
      {
        log::error(logcat, "Failed to save new key");
        return false;
      }
    }
    log::debug(logcat, "Loading key from file {}", path);
    return key.LoadFromFile(path);
  }

  bool
  KeyManager::needBackup() const
  {
    return m_needBackup;
  }

}  // namespace llarp
