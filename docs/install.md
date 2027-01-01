# Supported Platforms

Tier 1:

* [Linux](#linux-install) (amd64/arm64)
* [FreeBSD](#freebsd-install)

Tier 2:

* [Android](#apk-install) (maintainer needed)

Official builds are not provided for:

* [Windows](#windows-install)
* [MacOS](#macos-install)
* iPhone
* Homebrew

Apple VPN platform code still exists in-tree, but macOS is not an officially supported release target.

# Building

Build requirements:

* Git
* CMake >= 3.21
* A C++20 capable compiler
* pkg-config
* libuv
* libsodium >= 1.0.18
* libcrypt / libxcrypt on Linux, unless `WITH_LIBCRYPT=OFF` or a static build. On Debian and Ubuntu the development package is `libcrypt-dev`. CMake also defaults `WITH_LIBCRYPT=ON` on macOS.
* automake, autoconf, and libtool when using `-DBUILD_STATIC_DEPS=ON`

Optional:

* libsystemd (Linux systemd integration; CMake enables this when libsystemd is found)
* libjemalloc
* libgeoip
* ninja, ccache

Vendored submodules provide CLI11, fmt, spdlog, uvw, and Catch2 when suitable system packages are not used.

`-DBUILD_STATIC_DEPS=ON` downloads libuv and libsodium, enables `STATIC_LINK`, and turns off systemd, GeoIP, jemalloc, and the libcrypt default.

## Linux <span id="linux-install" />

Linux is the most supported platform. Compile from source via git.

For Debian, install the following packages:

    $ sudo apt install build-essential cmake git pkg-config automake autoconf libtool libuv1-dev libsodium-dev libcrypt-dev libsystemd-dev libgeoip-dev libjemalloc-dev

Clone the git repo and build:

    $ git clone --recursive https://github.com/majestrate/llarp
    $ cmake -B llarp/build -S llarp -DCMAKE_BUILD_TYPE=Release -DBUILD_SHARED_LIBS=OFF
    $ cmake --build llarp/build -j$(nproc)

If system libuv or libsodium are missing, CMake can download and build them:

    $ cmake -B llarp/build -S llarp -DCMAKE_BUILD_TYPE=Release -DBUILD_STATIC_DEPS=ON

For portable non-native builds targeting `x86-64-v3` CPUs (AVX2/FMA/BMI2), pass `-DNATIVE_BUILD=OFF -DWITH_X86_64_V3=ON`.

To install the binary:

    $ sudo cmake --install llarp/build

On Linux, `WITH_SETCAP=ON` is the default. Install then runs `setcap cap_net_admin,cap_net_bind_service=+eip` on `llarpd`. If `setcap` is missing, CMake skips installing the binary unless you pass `-DWITH_SETCAP=OFF`.

An example systemd unit can be found at `contrib/systemd/llarp.service`. That unit runs as user `_llarp`.

### Unit tests

    $ cmake -B llarp/build -S llarp -DCMAKE_BUILD_TYPE=Debug -DWITH_TESTS=ON
    $ cmake --build llarp/build -j$(nproc)
    $ cmake --build llarp/build --target check

### Docker

Initialize submodules before building the images:

    $ git submodule update --init --recursive
    $ docker build -t llarp .
    $ docker build -t llarp:alpine -f Dockerfile.alpine .
    $ docker build -t llarp:testnet -f Dockerfile.testnet .

The Debian image builds with the default Linux libcrypt setting. The Alpine image passes `-DWITH_LIBCRYPT=OFF`. Both production images start `contrib/docker/entrypoint.sh`, which runs `llarpd -r`. `Dockerfile.testnet` builds the local testnet variant with networking diagnostics/benchmarking tools and `contrib/docker/testnet/entrypoint.sh` for use with `contrib/docker/testnet/docker-compose.yml`.

## FreeBSD <span id="freebsd-install" />

FreeBSD currently has no VPN platform code. The daemon can be built, but creating a tunnel interface will fail at runtime.

    $ pkg install cmake git pkgconf libuv libsodium
    $ git clone --recursive https://github.com/majestrate/llarp
    $ cmake -B llarp/build -S llarp -DCMAKE_BUILD_TYPE=Release
    $ cmake --build llarp/build -j$(sysctl -n hw.ncpu)

install (root):

    # cmake --install llarp/build

## Windows / MacOS / Android <span id="windows-install" />  <span id="macos-install" /> <span id="apk-install" />

Official Windows and macOS builds have been discontinued.

The Android APK build is in need of a maintainer. The tree still contains Android VPN and JNI sources under `llarp/vpn/` and `jni/`.

## Running

The daemon binary is `llarpd`.

Generate a default client config and exit:

    $ llarpd -g

Generate a relay/router config:

    $ llarpd -r -g

Overwrite an existing config:

    $ llarpd -f -g

Run with the default config:

    $ llarpd

Run with an explicit config path:

    $ llarpd /path/to/llarpd.ini

Default paths:

| User | Data directory | Config file |
| --- | --- | --- |
| root | `/var/lib/llarpd` | `/var/lib/llarpd/llarpd.ini` |
| non-root | `~/.llarpd` | `~/.llarpd/llarpd.ini` |

Override the data directory with `[router] data-dir=` or `LLARP_DATA_DIR`. The data directory must already exist when the config is loaded.

On first start with no config path, `llarpd` creates the default config if it does not already exist. An explicit config path must already exist unless you pass `-g`.

A bootstrap file is loaded from `<data-dir>/bootstrap.signed` when no other bootstrap sources are configured. If that list is still empty, fallback bootstrap data compiled in from `contrib/bootstrap/` is used.

Creating a tunnel interface needs `CAP_NET_ADMIN` (and usually `CAP_NET_BIND_SERVICE` for DNS). On Linux, `cmake --install` can apply those capabilities with `setcap` when `WITH_SETCAP=ON`.

## Relay containers

The suggested relay deployment is the published container `ghcr.io/majestrate/llarp:latest` (Debian) or `ghcr.io/majestrate/llarp:latest-alpine` (Alpine), which track [nightly security rebuilds](docker.md#release-cadence) of the `release` branch. See [Docker images and release channels](docker.md) for all available tags. A sample Compose file is `contrib/docker/docker-compose.yml`:

    $ docker compose -f contrib/docker/docker-compose.yml up

Set `LLARP_PUBLIC_IP` to the relay public address before starting it. The sample publishes UDP port 1090 and stores runtime data in the `data` volume. The container entrypoint runs `llarpd -r`.

## Distro Packaging <span id="mom-cancel-my-meetings-arch-linux-broke-again" />

If you would like to maintain a package for your distro please let us know by opening up a github issue.

We have an [IRC network](ircs://irc.lokinet.io/llarp) if you plan on packaging this software please
idle there as well.

Currently, we do not have any distro packaging.

If you encountered an issue from someone packaging this software,
file an issue with that package maintainer and redirect them to our github issues.
