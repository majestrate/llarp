Directory for git submodules.

Current submodules:

* CLI11: command-line parser
* fmt: formatting library
* spdlog: logging library
* uvw: header-only libuv wrapper used by the event loop

Initialize them with:

    git submodule update --init --recursive

CMake can also use system packages when they are new enough:

* libfmt >= 12.1.0
* libspdlog >= 1.17.0
* CLI11 >= 2.6.2

`test/Catch2` is a separate submodule used when `-DWITH_TESTS=ON`.
