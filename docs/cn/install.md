# 支持的平台

> *注意：本文档使用 Google Gemini Neon Extra 自动翻译。*

第一梯队（Tier 1）：

* [Linux](#linux-install) (amd64/arm64)
* [FreeBSD](#freebsd-install)

第二梯队（Tier 2）：

* [Android](#apk-install)（急需维护者）

不提供官方构建的平台：

* [Windows](#windows-install)
* [MacOS](#macos-install)
* iPhone
* Homebrew

代码树中仍保留了 Apple VPN 平台代码，但 macOS 并非官方支持的发布目标。

# 构建

构建依赖：

* Git
* CMake >= 3.21
* 支持 C++20 的编译器
* pkg-config
* libuv
* libsodium >= 1.0.18
* Linux 上的 libcrypt / libxcrypt（除非设置 `WITH_LIBCRYPT=OFF` 或采用静态构建）。在 Debian 和 Ubuntu 上开发包名为 `libcrypt-dev`。CMake 在 macOS 上默认也启用 `WITH_LIBCRYPT=ON`。
* 使用 `-DBUILD_STATIC_DEPS=ON` 时需要 automake、autoconf 和 libtool

可选依赖：

* libsystemd（Linux systemd 集成；检测到 libsystemd 时 CMake 会自动启用）
* libjemalloc
* libgeoip
* ninja, ccache

当不使用合适的系统软件包时，内置子模块会提供 CLI11、fmt、spdlog 和 Catch2。

`-DBUILD_STATIC_DEPS=ON` 会下载 libuv 和 libsodium，启用 `STATIC_LINK`，并关闭 systemd、GeoIP、jemalloc 以及默认的 libcrypt。

## Linux <span id="linux-install" />

Linux 是支持最完善的平台，请通过 git 从源码编译。

在 Debian 上安装以下软件包：

    $ sudo apt install build-essential cmake git pkg-config automake autoconf libtool libuv1-dev libsodium-dev libcrypt-dev libsystemd-dev libgeoip-dev libjemalloc-dev

克隆 git 仓库并编译：

    $ git clone --recursive https://github.com/majestrate/llarp
    $ cmake -B llarp/build -S llarp -DCMAKE_BUILD_TYPE=Release -DBUILD_SHARED_LIBS=OFF
    $ cmake --build llarp/build -j$(nproc)

如果系统缺少 libuv 或 libsodium，CMake 可以自动下载并编译它们：

    $ cmake -B llarp/build -S llarp -DCMAKE_BUILD_TYPE=Release -DBUILD_STATIC_DEPS=ON

如需面向 `x86-64-v3` CPU（AVX2/FMA/BMI2）的可移植非本机构建，请传递 `-DNATIVE_BUILD=OFF -DWITH_X86_64_V3=ON`。

安装可执行文件：

    $ sudo cmake --install llarp/build

在 Linux 上默认启用 `WITH_SETCAP=ON`，安装时会对 `llarpd` 执行 `setcap cap_net_admin,cap_net_bind_service=+eip`。若缺少 `setcap`，除非传递 `-DWITH_SETCAP=OFF`，否则 CMake 会跳过安装该二进制文件。

示例 systemd 服务单元位于 `contrib/systemd/llarp.service`，默认以 `_llarp` 用户运行。

### 单元测试

    $ cmake -B llarp/build -S llarp -DCMAKE_BUILD_TYPE=Debug -DWITH_TESTS=ON
    $ cmake --build llarp/build -j$(nproc)
    $ cmake --build llarp/build --target check

### Docker

构建镜像前请先初始化子模块：

    $ git submodule update --init --recursive
    $ docker build -t llarp .
    $ docker build -t llarp:alpine -f Dockerfile.alpine .
    $ docker build -t llarp:testnet -f Dockerfile.testnet .

Debian 镜像使用 Linux 默认的 libcrypt 设置进行构建；Alpine 镜像会传入 `-DWITH_LIBCRYPT=OFF`。两个生产镜像均启动 `contrib/docker/entrypoint.sh`，该脚本运行 `llarpd -r`。`Dockerfile.testnet` 构建带有网络诊断与基准测试工具的本地测试网变体，使用 `contrib/docker/testnet/entrypoint.sh` 并配合 `contrib/docker/testnet/docker-compose.yml` 运行。

## FreeBSD <span id="freebsd-install" />

FreeBSD 目前没有 VPN 平台代码。虽然可以编译守护进程，但运行时创建隧道接口会失败。

    $ pkg install cmake git pkgconf libuv libsodium
    $ git clone --recursive https://github.com/majestrate/llarp
    $ cmake -B llarp/build -S llarp -DCMAKE_BUILD_TYPE=Release
    $ cmake --build llarp/build -j$(sysctl -n hw.ncpu)

安装（root）：

    # cmake --install llarp/build

## Windows / MacOS / Android <span id="windows-install" />  <span id="macos-install" /> <span id="apk-install" />

Windows 和 macOS 的官方构建已停止维护。

Android APK 构建需要维护者。代码树中仍保留位于 `llarp/vpn/` 和 `jni/` 下的 Android VPN 与 JNI 源码。

## 运行

守护进程二进制文件名为 `llarpd`。

生成默认客户端配置并退出：

    $ llarpd -g

生成中继/路由器配置：

    $ llarpd -r -g

覆盖现有配置：

    $ llarpd -f -g

使用默认配置运行：

    $ llarpd

使用指定配置路径运行：

    $ llarpd /path/to/llarpd.ini

默认路径：

| 用户 | 数据目录 | 配置文件 |
| --- | --- | --- |
| root | `/var/lib/llarpd` | `/var/lib/llarpd/llarpd.ini` |
| 非 root | `~/.llarpd` | `~/.llarpd/llarpd.ini` |

可通过 `[router] data-dir=` 或 `LLARP_DATA_DIR` 覆盖数据目录。加载配置时数据目录必须已存在。

首次不带配置路径启动时，若默认配置不存在，`llarpd` 会自动创建。显式指定的配置路径必须已经存在，除非传入 `-g`。

若未配置其他引导源，则会从 `<data-dir>/bootstrap.signed` 加载引导文件。若该列表仍为空，则会使用由 `contrib/bootstrap/` 编译内置的备用引导数据。

创建隧道接口需要 `CAP_NET_ADMIN`（DNS 通常还需要 `CAP_NET_BIND_SERVICE`）。在 Linux 上启用 `WITH_SETCAP=ON` 时，`cmake --install` 可通过 `setcap` 授予这些权限。

## 中继容器

推荐的中继部署方式是使用已发布的容器 `ghcr.io/majestrate/llarp:latest`（Debian）或 `ghcr.io/majestrate/llarp:latest-alpine`（Alpine），它们跟踪 `release` 分支的[每晚安全重建](docker.md#release-cadence)。有关所有可用标签请参阅[Docker 镜像与发布通道](docker.md)。示例 Compose 文件位于 `contrib/docker/docker-compose.yml`：

    $ docker compose -f contrib/docker/docker-compose.yml up

启动前请将 `LLARP_PUBLIC_IP` 设为中继的公网地址。该示例开放 UDP 端口 1090，并将运行数据保存在 `data` 卷中。容器入口脚本会运行 `llarpd -r`。

## 发行版打包 <span id="mom-cancel-my-meetings-arch-linux-broke-again" />

如果你希望为自己的发行版维护软件包，请在 GitHub 上提交 issue 告知我们。

我们有一个 [IRC 网络](ircs://irc.lokinet.io/llarp)，如果你计划打包本软件，也欢迎在频道中保持在线交流。

目前我们尚未提供任何官方发行版软件包。

如果你在第三方打包的版本中遇到问题，请先向该软件包维护者反馈，并引导其到我们的 GitHub issues。
