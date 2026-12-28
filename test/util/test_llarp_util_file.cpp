#include <llarp/util/file.hpp>
#include <llarp/util/fs.hpp>

#include <test_util.hpp>
#include <catch2/catch.hpp>

#include <fstream>
#include <sys/stat.h>

using namespace llarp;

TEST_CASE("EnsurePrivateFile forces 0600 on existing key files")
{
  const fs::path path = test::randFilename();
  test::FileGuard guard{path};

  {
    fs::ofstream out{path};
    REQUIRE(out.is_open());
    out << "secret";
  }

  REQUIRE(::chmod(path.string().c_str(), 0660) == 0);

  const auto ec = util::EnsurePrivateFile(path);
  REQUIRE(not ec);

  struct stat st
  {
  };
  REQUIRE(::stat(path.string().c_str(), &st) == 0);
  CHECK((st.st_mode & 0777) == 0600);
}

TEST_CASE("EnsurePrivateFile creates missing files as 0600")
{
  const fs::path path = test::randFilename();
  test::FileGuard guard{path};

  REQUIRE(not fs::exists(path));
  const auto ec = util::EnsurePrivateFile(path);
  REQUIRE(not ec);
  REQUIRE(fs::exists(path));

  struct stat st
  {
  };
  REQUIRE(::stat(path.string().c_str(), &st) == 0);
  CHECK((st.st_mode & 0777) == 0600);
}
