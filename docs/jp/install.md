# サポート対象プラットフォーム

> *注: このドキュメントは Google Gemini Neon Extra を使用して自動翻訳されています。*

Tier 1:

* [Linux](#linux-install) (amd64/arm64)
* [FreeBSD](#freebsd-install)

Tier 2:

* [Android](#apk-install)（メンテナ募集中）

公式ビルドは以下では提供されていません:

* [Windows](#windows-install)
* [MacOS](#macos-install)
* iPhone
* Homebrew

Apple VPN プラットフォーム用コードはリポジトリ内に残っていますが、macOS は公式サポート対象のリリースプラットフォームではありません。

# ビルド

ビルド要件:

* Git
* CMake >= 3.21
* C++20 対応コンパイラ
* pkg-config
* libuv
* libsodium >= 1.0.18
* Linux では libcrypt / libxcrypt（`WITH_LIBCRYPT=OFF` または静的ビルドを除く）。Debian や Ubuntu の開発パッケージ名は `libcrypt-dev` です。CMake は macOS でもデフォルトで `WITH_LIBCRYPT=ON` を有効にします。
* `-DBUILD_STATIC_DEPS=ON` 使用時は automake、autoconf、libtool

オプション:

* libsystemd（Linux systemd 統合。libsystemd が見つかると CMake が有効化します）
* libjemalloc
* libgeoip
* ninja, ccache

適切なシステムパッケージが使われない場合、同梱サブモジュールが CLI11、fmt、spdlog、Catch2 を提供します。

`-DBUILD_STATIC_DEPS=ON` を指定すると libuv と libsodium をダウンロードし、`STATIC_LINK` を有効化し、systemd・GeoIP・jemalloc および libcrypt のデフォルト有効化を無効にします。

## Linux <span id="linux-install" />

Linux は最も手厚くサポートされているプラットフォームです。git 経由でソースからコンパイルしてください。

Debian では以下のパッケージをインストールします:

    $ sudo apt install build-essential cmake git pkg-config automake autoconf libtool libuv1-dev libsodium-dev libcrypt-dev libsystemd-dev libgeoip-dev libjemalloc-dev

git リポジトリをクローンしてビルドします:

    $ git clone --recursive https://github.com/majestrate/llarp
    $ cmake -B llarp/build -S llarp -DCMAKE_BUILD_TYPE=Release -DBUILD_SHARED_LIBS=OFF
    $ cmake --build llarp/build -j$(nproc)

システムに libuv または libsodium がない場合、CMake がダウンロードしてビルドできます:

    $ cmake -B llarp/build -S llarp -DCMAKE_BUILD_TYPE=Release -DBUILD_STATIC_DEPS=ON

`x86-64-v3` CPU（AVX2/FMA/BMI2）向けのポータブルな非ネイティブビルドを行う場合は `-DNATIVE_BUILD=OFF -DWITH_X86_64_V3=ON` を指定してください。

バイナリをインストールするには:

    $ sudo cmake --install llarp/build

Linux では `WITH_SETCAP=ON` がデフォルトです。インストール時に `llarpd` へ `setcap cap_net_admin,cap_net_bind_service=+eip` を実行します。`setcap` がない場合、`-DWITH_SETCAP=OFF` を渡さない限り CMake はバイナリのインストールをスキップします。

systemd ユニットの例は `contrib/systemd/llarp.service` にあります。このユニットは `_llarp` ユーザーで実行されます。

### ユニットテスト

    $ cmake -B llarp/build -S llarp -DCMAKE_BUILD_TYPE=Debug -DWITH_TESTS=ON
    $ cmake --build llarp/build -j$(nproc)
    $ cmake --build llarp/build --target check

### Docker

イメージをビルドする前にサブモジュールを初期化してください:

    $ git submodule update --init --recursive
    $ docker build -t llarp .
    $ docker build -t llarp:alpine -f Dockerfile.alpine .
    $ docker build -t llarp:testnet -f Dockerfile.testnet .

Debian イメージは Linux のデフォルト libcrypt 設定でビルドされます。Alpine イメージは `-DWITH_LIBCRYPT=OFF` を指定します。両方の本番イメージは `contrib/docker/entrypoint.sh` を起動し、`llarpd -r` を実行します。`Dockerfile.testnet` はネットワーク診断・ベンチマークツールと `contrib/docker/testnet/entrypoint.sh` を備えたローカルテストネット向けイメージで、`contrib/docker/testnet/docker-compose.yml` と組み合わせて使います。

## FreeBSD <span id="freebsd-install" />

FreeBSD には現在 VPN プラットフォームコードがありません。デーモンのビルドは可能ですが、実行時のトンネルインターフェース作成は失敗します。

    $ pkg install cmake git pkgconf libuv libsodium
    $ git clone --recursive https://github.com/majestrate/llarp
    $ cmake -B llarp/build -S llarp -DCMAKE_BUILD_TYPE=Release
    $ cmake --build llarp/build -j$(sysctl -n hw.ncpu)

インストール（root）:

    # cmake --install llarp/build

## Windows / MacOS / Android <span id="windows-install" />  <span id="macos-install" /> <span id="apk-install" />

Windows および macOS の公式ビルドは終了しました。

Android APK ビルドはメンテナを募集しています。リポジトリ内には `llarp/vpn/` および `jni/` 配下に Android VPN / JNI ソースが残っています。

## 実行

デーモンバイナリは `llarpd` です。

デフォルトのクライアント設定を生成して終了:

    $ llarpd -g

リレー / ルーター設定を生成:

    $ llarpd -r -g

既存の設定を上書き:

    $ llarpd -f -g

デフォルト設定で実行:

    $ llarpd

明示的な設定ファイルパスを指定して実行:

    $ llarpd /path/to/llarpd.ini

デフォルトパス:

| ユーザー | データディレクトリ | 設定ファイル |
| --- | --- | --- |
| root | `/var/lib/llarpd` | `/var/lib/llarpd/llarpd.ini` |
| 非 root | `~/.llarpd` | `~/.llarpd/llarpd.ini` |

データディレクトリは `[router] data-dir=` または `LLARP_DATA_DIR` で上書きできます。設定読み込み時にデータディレクトリは既に存在している必要があります。

設定パスを指定せず初回起動した場合、デフォルト設定がなければ `llarpd` が作成します。明示的に指定した設定パスは、`-g` を指定しない限り既に存在している必要があります。

他にブートストラップソースが設定されていない場合、`<data-dir>/bootstrap.signed` からブートストラップファイルが読み込まれます。それでもリストが空の場合は `contrib/bootstrap/` から組み込まれたフォールバック用ブートストラップデータが使用されます。

トンネルインターフェースの作成には `CAP_NET_ADMIN`（DNS には通常 `CAP_NET_BIND_SERVICE` も）が必要です。Linux では `WITH_SETCAP=ON` のとき `cmake --install` が `setcap` でこれらのケーパビリティを付与できます。

## リレーコンテナ

推奨されるリレーデプロイ方法は、公開コンテナ `ghcr.io/majestrate/llarp:latest`（Debian）または `ghcr.io/majestrate/llarp:latest-alpine`（Alpine）です。これらは `release` ブランチの[毎晩のセキュリティリビルド](docker.md#release-cadence)を追跡します。利用可能なすべてのタグについては[Docker イメージとリリースチャンネル](docker.md)を参照してください。サンプルの Compose ファイルは `contrib/docker/docker-compose.yml` です:

    $ docker compose -f contrib/docker/docker-compose.yml up

起動前に `LLARP_PUBLIC_IP` をリレーのパブリックアドレスに設定してください。サンプルは UDP ポート 1090 を公開し、実行時データを `data` ボリュームに保存します。コンテナのエントリーポイントは `llarpd -r` を実行します。

## ディストリビューション向けパッケージング <span id="mom-cancel-my-meetings-arch-linux-broke-again" />

お使いのディストリビューション向けにパッケージをメンテナンスしていただける場合は、GitHub の issue を立ててお知らせください。

[IRC ネットワーク](ircs://irc.lokinet.io/llarp)もありますので、パッケージングを予定されている方はぜひチャンネルにもご参加ください。

現在、公式のディストリビューションパッケージは提供していません。

サードパーティ製パッケージで問題が発生した場合は、まずそのパッケージメンテナに報告し、当社の GitHub issues へ誘導してください。
