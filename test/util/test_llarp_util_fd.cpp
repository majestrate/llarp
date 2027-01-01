#include <llarp/util/fd.hpp>

#include <catch2/catch.hpp>

#include <array>
#include <cerrno>
#include <fcntl.h>
#include <unistd.h>

TEST_CASE("util::FD closes valid descriptor on destruction and tolerates -1", "[util][fd]")
{
  std::array<int, 2> fds{-1, -1};
  REQUIRE(::pipe(fds.data()) == 0);
  const int read_fd = fds[0];
  {
    llarp::util::FD guard{read_fd};
    CHECK(guard.fd() == read_fd);
    CHECK(static_cast<int>(guard) == read_fd);
    CHECK(::fcntl(read_fd, F_GETFD) != -1);
  }
  CHECK(::fcntl(read_fd, F_GETFD) == -1);
  CHECK(errno == EBADF);
  ::close(fds[1]);

  // Invalid fd (-1) must not fail or crash on destruction.
  {
    llarp::util::FD invalid{-1};
    CHECK(invalid.fd() == -1);
  }
}
