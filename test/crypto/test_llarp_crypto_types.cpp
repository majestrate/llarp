#include <llarp/crypto/keyfile.hpp>
#include <llarp/crypto/types.hpp>
#include <llarp/util/file.hpp>

#include <fmt/format.h>
#include <fstream>
#include <string>

#include <test_util.hpp>
#include <catch2/catch.hpp>

extern "C" {
#include <sys/stat.h>
#include <unistd.h>
}

struct ToStringData
{
  llarp::PubKey::Data input;
  std::string output;
};

llarp::PubKey::Data empty = {};
llarp::PubKey::Data full = {{0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
                             0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
                             0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff}};

// clang-format off
std::vector<ToStringData> toStringData{
    {empty, "0000000000000000000000000000000000000000000000000000000000000000"},
    {full, "ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff"},
};
// clang-format on

TEST_CASE("PubKey-string conversion")
{
  auto d = GENERATE(from_range(toStringData));

  SECTION("To string")
  {
    llarp::PubKey key(d.input);

    REQUIRE(key.ToString() == d.output);
  }

  SECTION("From string")
  {
    llarp::PubKey key;

    REQUIRE(key.FromString(d.output));
    REQUIRE(key == llarp::PubKey(d.input));
  }
}

TEST_CASE("PubKey::FromString rejects non-hex")
{
  llarp::PubKey key;
  key.Fill(0x42);
  const auto original = key;

  REQUIRE_FALSE(key.FromString(std::string(64, 'z')));
  REQUIRE(key == original);

  std::string almost_hex(63, 'a');
  almost_hex.push_back('g');
  REQUIRE_FALSE(key.FromString(almost_hex));
  REQUIRE(key == original);

  REQUIRE_FALSE(key.FromString(std::string(63, 'a')));
  REQUIRE_FALSE(key.FromString(std::string(65, 'a')));
}

TEST_CASE("PQKeyPair formatting")
{
  static_assert(llarp::IsToStringFormattable<llarp::PQKeyPair>);
  static_assert(not llarp::allow_raw_randomize<llarp::PQKeyPair>);
  llarp::PQKeyPair pqkp;
  pqkp.Fill(0x42);
  REQUIRE(pqkp.ToString() == "[PQKeyPair]");
  REQUIRE(fmt::format("{}", pqkp) == "[PQKeyPair]");
}

TEST_CASE("WipeArray and MemWipe zero buffers")
{
  llarp::WipeArray<32> arr;
  arr.Fill(0xAA);
  REQUIRE_FALSE(arr.IsZero());
  arr.Zero();
  REQUIRE(arr.IsZero());

  std::array<byte_t, 32> buf{};
  buf.fill(0x55);
  {
    llarp::MemWipe wipe{&buf};
    REQUIRE_FALSE(llarp::IsZero(buf));
  }
  REQUIRE(llarp::IsZero(buf));
}

// Concerns
// - file missing
// - file empty
// - file too small
// - file too large
// - raw buffer
// - bencoded

struct TestCryptoTypesSecret
{
  std::string filename;
  fs::path p;

  TestCryptoTypesSecret() : filename(llarp::test::randFilename()), p(filename)
  {}
};

TEST_CASE_METHOD(TestCryptoTypesSecret, "secret_key_from_file_missing")
{
  // Verify loading an empty file fails cleanly.
  REQUIRE_FALSE(fs::exists(fs::status(p)));

  llarp::SecretKey key;
  REQUIRE_FALSE(llarp::LoadKeyFromFile(key, p));

  // Verify we didn't create a file
  REQUIRE_FALSE(fs::exists(fs::status(p)));
}

TEST_CASE_METHOD(TestCryptoTypesSecret, "secret_key_from_file_empty")
{
  // Verify loading an empty file fails cleanly.
  REQUIRE_FALSE(fs::exists(fs::status(p)));

  // Create empty file
  std::fstream f;
  f.open(filename, std::ios::out | std::ios::binary);
  f.close();

  llarp::test::FileGuard guard(p);

  llarp::SecretKey key;
  REQUIRE_FALSE(llarp::LoadKeyFromFile(key, p));

  // Verify we didn't delete the file
  REQUIRE(fs::exists(fs::status(fs::path(filename))));
}

TEST_CASE_METHOD(TestCryptoTypesSecret, "secret_key_from_file_smaller")
{
  // Verify loading a file which is too small fails cleanly.
  REQUIRE_FALSE(fs::exists(fs::status(p)));

  // Create empty file
  std::fstream f;
  f.open(filename, std::ios::out | std::ios::binary);
  std::fill_n(std::ostream_iterator<byte_t>(f), llarp::SecretKey::SIZE / 2, 0xAA);
  f.close();

  llarp::test::FileGuard guard(p);

  llarp::SecretKey key;
  REQUIRE_FALSE(llarp::LoadKeyFromFile(key, p));

  // Verify we didn't delete the file
  REQUIRE(fs::exists(fs::status(fs::path(filename))));
}

TEST_CASE_METHOD(TestCryptoTypesSecret, "secret_key_from_file_smaller_bencode")
{
  // Verify loading a file which is too small fails cleanly.
  REQUIRE_FALSE(fs::exists(fs::status(p)));

  // Create empty file
  std::fstream f;
  f.open(filename, std::ios::out | std::ios::binary);
  f.write("32:", 3);
  std::fill_n(std::ostream_iterator<byte_t>(f), 32, 0xAA);
  f.close();

  llarp::test::FileGuard guard(p);

  llarp::SecretKey key;
  REQUIRE_FALSE(llarp::LoadKeyFromFile(key, p));

  // Verify we didn't delete the file
  REQUIRE(fs::exists(fs::status(fs::path(filename))));
}

TEST_CASE_METHOD(TestCryptoTypesSecret, "secret_key_from_file_smaller_corrupt_bencode")
{
  // Verify loading a file which is too small + corrupt fails cleanly.
  REQUIRE_FALSE(fs::exists(fs::status(p)));

  // Create empty file
  std::fstream f;
  f.open(filename, std::ios::out | std::ios::binary);
  f.write("256:", 4);
  std::fill_n(std::ostream_iterator<byte_t>(f), 32, 0xAA);
  f.close();

  llarp::test::FileGuard guard(p);

  llarp::SecretKey key;
  REQUIRE_FALSE(llarp::LoadKeyFromFile(key, p));

  // Verify we didn't delete the file
  REQUIRE(fs::exists(fs::status(fs::path(filename))));
}

TEST_CASE_METHOD(TestCryptoTypesSecret, "secret_key_from_file_larger")
{
  // Verify loading a file which is too large fails cleanly.
  REQUIRE_FALSE(fs::exists(fs::status(p)));

  // Create empty file
  std::fstream f;
  f.open(filename, std::ios::out | std::ios::binary);
  std::fill_n(std::ostream_iterator<byte_t>(f), llarp::SecretKey::SIZE * 2, 0xAA);
  f.close();

  llarp::test::FileGuard guard(p);

  llarp::SecretKey key;
  REQUIRE_FALSE(llarp::LoadKeyFromFile(key, p));

  // Verify we didn't delete the file
  REQUIRE(fs::exists(fs::status(fs::path(filename))));
}

TEST_CASE_METHOD(TestCryptoTypesSecret, "secret_key_from_file_larger_bencode")
{
  // Verify loading a file which is too large fails cleanly.
  REQUIRE_FALSE(fs::exists(fs::status(p)));

  // Create empty file
  std::fstream f;
  f.open(filename, std::ios::out | std::ios::binary);
  f.write("256:", 4);
  std::fill_n(std::ostream_iterator<byte_t>(f), 256, 0xAA);
  f.close();

  llarp::test::FileGuard guard(p);

  llarp::SecretKey key;
  REQUIRE_FALSE(llarp::LoadKeyFromFile(key, p));

  // Verify we didn't delete the file
  REQUIRE(fs::exists(fs::status(fs::path(filename))));
}

TEST_CASE_METHOD(TestCryptoTypesSecret, "secret_key_from_file_happy_raw")
{
  // Verify loading a valid raw file succeeds.
  REQUIRE_FALSE(fs::exists(fs::status(p)));

  // Create empty file
  std::fstream f;
  f.open(filename, std::ios::out | std::ios::binary);
  std::fill_n(std::ostream_iterator<byte_t>(f), llarp::SecretKey::SIZE, 0xAA);
  f.close();

  llarp::test::FileGuard guard(p);

  llarp::SecretKey key;
  REQUIRE(llarp::LoadKeyFromFile(key, p));

  // Verify we didn't delete the file
  REQUIRE(fs::exists(fs::status(fs::path(filename))));
}

TEST_CASE_METHOD(TestCryptoTypesSecret, "secret_key_from_file_happy_bencode")
{
  // Verify loading a valid bencoded file succeeds.
  REQUIRE_FALSE(fs::exists(fs::status(p)));

  // Create empty file
  std::fstream f;
  f.open(filename, std::ios::out | std::ios::binary);
  f.write("64:", 4);
  std::fill_n(std::ostream_iterator<byte_t>(f), llarp::SecretKey::SIZE, 0xAA);
  f.close();

  llarp::test::FileGuard guard(p);

  llarp::SecretKey key;
  REQUIRE(llarp::LoadKeyFromFile(key, p));

  // Verify we didn't delete the file
  REQUIRE(fs::exists(fs::status(fs::path(filename))));
}

// Save to file

// Concerns
// - file not writeable
// - happy path


TEST_CASE_METHOD(TestCryptoTypesSecret, "secret_key_to_missing_file")
{
  // Verify writing to an unwritable file fails.
  // Assume we're not running as root, so can't write to [C:]/
  // if we are root just skip this test
  if (getuid() == 0)
    return;
  filename = "/" + filename;
  p = filename;
  REQUIRE_FALSE(fs::exists(fs::status(p)));

  llarp::test::FileGuard guard(p);

  llarp::SecretKey key;
  REQUIRE_FALSE(llarp::SaveKeyToFile(key, p));

  // Verify we didn't create the file
  REQUIRE_FALSE(fs::exists(fs::status(fs::path(filename))));
}

TEST_CASE_METHOD(TestCryptoTypesSecret, "secret_key_to_file")
{
  REQUIRE_FALSE(fs::exists(fs::status(p)));

  llarp::test::FileGuard guard(p);

  llarp::SecretKey key;
  ::randombytes(key.data(), key.size());
  REQUIRE(llarp::SaveKeyToFile(key, p));

  // Verify we created the file
  REQUIRE(fs::exists(fs::status(fs::path(filename))));

  const auto perms = fs::status(p).permissions();
  REQUIRE((perms & fs::perms::group_all) == fs::perms::none);
  REQUIRE((perms & fs::perms::others_all) == fs::perms::none);
  REQUIRE((perms & fs::perms::owner_read) != fs::perms::none);
  REQUIRE((perms & fs::perms::owner_write) != fs::perms::none);

  llarp::SecretKey other;
  REQUIRE(llarp::LoadKeyFromFile(other, p));

  REQUIRE(other == key);
}

TEST_CASE_METHOD(TestCryptoTypesSecret, "EnsurePrivateFile tightens permissions")
{
  {
    std::ofstream f(filename, std::ios::out | std::ios::binary);
    f.close();
  }
  llarp::test::FileGuard guard(p);

  for (const mode_t mode : {mode_t{0777}, mode_t{0670}})
  {
    REQUIRE(::chmod(filename.c_str(), mode) == 0);
    const auto ec = llarp::util::EnsurePrivateFile(p);
    REQUIRE_FALSE(ec);

    const auto perms = fs::status(p).permissions();
    const auto forbidden = fs::perms::group_all | fs::perms::others_all | fs::perms::owner_exec;
    REQUIRE((perms & forbidden) == fs::perms::none);
    REQUIRE((perms & fs::perms::owner_read) == fs::perms::owner_read);
    REQUIRE((perms & fs::perms::owner_write) == fs::perms::owner_write);
  }
}

TEST_CASE_METHOD(TestCryptoTypesSecret, "EnsurePrivateFile and LoadFromFile handle errors")
{
  // Create a regular file and attempt to treat it as a parent directory.
  {
    std::ofstream f(filename, std::ios::out | std::ios::binary);
    f.close();
  }
  llarp::test::FileGuard guard(p);

  const fs::path invalid_child = p / "child.key";
  std::error_code ec;
  REQUIRE_NOTHROW(ec = llarp::util::EnsurePrivateFile(invalid_child));
  REQUIRE(ec);

  llarp::SecretKey key;
  bool loaded = true;
  REQUIRE_NOTHROW(loaded = llarp::LoadKeyFromFile(key, invalid_child));
  REQUIRE_FALSE(loaded);

  // Also test an unreadable directory (EACCES from fs::exists) when not root.
  if (getuid() != 0)
  {
    const fs::path locked_dir = llarp::test::randFilename();
    REQUIRE(fs::create_directory(locked_dir));
    llarp::test::FileGuard dir_guard(locked_dir);
    REQUIRE(::chmod(locked_dir.c_str(), 0000) == 0);

    std::error_code dir_ec;
    REQUIRE_NOTHROW(dir_ec = llarp::util::EnsurePrivateFile(locked_dir / "secret.key"));
    bool dir_loaded = true;
    REQUIRE_NOTHROW(dir_loaded = llarp::LoadKeyFromFile(key, locked_dir / "secret.key"));
    REQUIRE(::chmod(locked_dir.c_str(), 0700) == 0);

    REQUIRE(dir_ec);
    REQUIRE_FALSE(dir_loaded);
  }
}

TEST_CASE_METHOD(TestCryptoTypesSecret, "IdentitySecret load roundtrip")
{
  std::array<byte_t, llarp::IdentitySecret::SIZE> expected{};
  expected.fill(0x5A);
  {
    std::ofstream f(filename, std::ios::out | std::ios::binary);
    f.write(
        reinterpret_cast<const char*>(expected.data()),
        static_cast<std::streamsize>(expected.size()));
  }
  llarp::test::FileGuard guard(p);

  llarp::IdentitySecret secret;
  REQUIRE(llarp::LoadKeyFromFile(secret, p));
  REQUIRE(secret.as_array() == expected);
}
