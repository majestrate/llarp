# Unterstützte Plattformen

> *Hinweis: Diese Dokumentation wurde automatisch mit Google Gemini Neon Extra übersetzt.*

Stufe 1:

* [Linux](#linux-install) (amd64/arm64)
* [FreeBSD](#freebsd-install)

Stufe 2:

* [Android](#apk-install) (Maintainer gesucht)

Offizielle Builds werden nicht bereitgestellt für:

* [Windows](#windows-install)
* [MacOS](#macos-install)
* iPhone
* Homebrew

Plattformcode für Apple-VPN ist noch im Repository vorhanden, macOS ist jedoch kein offiziell unterstütztes Release-Ziel.

# Kompilieren

Build-Voraussetzungen:

* Git
* CMake >= 3.21
* Ein C++20-fähiger Compiler
* pkg-config
* libuv
* libsodium >= 1.0.18
* libcrypt / libxcrypt unter Linux, sofern nicht `WITH_LIBCRYPT=OFF` oder ein statischer Build verwendet wird. Unter Debian und Ubuntu heißt das Entwicklungspaket `libcrypt-dev`. CMake setzt unter macOS standardmäßig ebenfalls `WITH_LIBCRYPT=ON`.
* automake, autoconf und libtool bei Verwendung von `-DBUILD_STATIC_DEPS=ON`

Optional:

* libsystemd (Linux-systemd-Integration; CMake aktiviert dies automatisch, wenn libsystemd gefunden wird)
* libjemalloc
* libgeoip
* ninja, ccache

Enthaltene Submodule stellen CLI11, fmt, spdlog und Catch2 bereit, wenn keine passenden Systempakete verwendet werden.

`-DBUILD_STATIC_DEPS=ON` lädt libuv und libsodium herunter, aktiviert `STATIC_LINK` und deaktiviert systemd, GeoIP, jemalloc sowie den libcrypt-Standard.

## Linux <span id="linux-install" />

Linux ist die am besten unterstützte Plattform. Kompiliere aus den Quellen über Git.

Unter Debian installiere die folgenden Pakete:

    $ sudo apt install build-essential cmake git pkg-config automake autoconf libtool libuv1-dev libsodium-dev libcrypt-dev libsystemd-dev libgeoip-dev libjemalloc-dev

Klone das Git-Repository und baue das Projekt:

    $ git clone --recursive https://github.com/majestrate/llarp
    $ cmake -B llarp/build -S llarp -DCMAKE_BUILD_TYPE=Release -DBUILD_SHARED_LIBS=OFF
    $ cmake --build llarp/build -j$(nproc)

Falls libuv oder libsodium auf dem System fehlen, kann CMake sie herunterladen und kompilieren:

    $ cmake -B llarp/build -S llarp -DCMAKE_BUILD_TYPE=Release -DBUILD_STATIC_DEPS=ON

Für portable nicht-native Builds für `x86-64-v3`-CPUs (AVX2/FMA/BMI2) gib `-DNATIVE_BUILD=OFF -DWITH_X86_64_V3=ON` an.

Um die Binärdatei zu installieren:

    $ sudo cmake --install llarp/build

Unter Linux ist `WITH_SETCAP=ON` die Standardeinstellung. Bei der Installation wird `setcap cap_net_admin,cap_net_bind_service=+eip` auf `llarpd` ausgeführt. Fehlt `setcap`, überspringt CMake die Installation der Binärdatei, sofern du nicht `-DWITH_SETCAP=OFF` angibst.

Eine Beispiel-systemd-Unit befindet sich unter `contrib/systemd/llarp.service`. Diese Unit läuft als Benutzer `_llarp`.

### Unit-Tests

    $ cmake -B llarp/build -S llarp -DCMAKE_BUILD_TYPE=Debug -DWITH_TESTS=ON
    $ cmake --build llarp/build -j$(nproc)
    $ cmake --build llarp/build --target check

### Docker

Initialisiere die Submodule vor dem Bau der Images:

    $ git submodule update --init --recursive
    $ docker build -t llarp .
    $ docker build -t llarp:alpine -f Dockerfile.alpine .
    $ docker build -t llarp:testnet -f Dockerfile.testnet .

Das Debian-Image baut mit der Linux-Standardeinstellung für libcrypt. Das Alpine-Image übergibt `-DWITH_LIBCRYPT=OFF`. Beide Produktions-Images starten `contrib/docker/entrypoint.sh`, das `llarpd -r` ausführt. `Dockerfile.testnet` baut die lokale Testnet-Variante mit Netzwerkdiagnose- und Benchmarking-Werkzeugen sowie `contrib/docker/testnet/entrypoint.sh` zur Verwendung mit `contrib/docker/testnet/docker-compose.yml`.

## FreeBSD <span id="freebsd-install" />

FreeBSD verfügt derzeit über keinen VPN-Plattformcode. Der Daemon lässt sich kompilieren, das Erstellen eines Tunnel-Interfaces schlägt zur Laufzeit jedoch fehl.

    $ pkg install cmake git pkgconf libuv libsodium
    $ git clone --recursive https://github.com/majestrate/llarp
    $ cmake -B llarp/build -S llarp -DCMAKE_BUILD_TYPE=Release
    $ cmake --build llarp/build -j$(sysctl -n hw.ncpu)

Installation (root):

    # cmake --install llarp/build

## Windows / MacOS / Android <span id="windows-install" />  <span id="macos-install" /> <span id="apk-install" />

Offizielle Builds für Windows und macOS wurden eingestellt.

Der Android-APK-Build benötigt einen Maintainer. Das Repository enthält weiterhin Android-VPN- und JNI-Quellen unter `llarp/vpn/` und `jni/`.

## Ausführen

Die Daemon-Binärdatei heißt `llarpd`.

Standard-Client-Konfiguration erzeugen und beenden:

    $ llarpd -g

Relay-/Router-Konfiguration erzeugen:

    $ llarpd -r -g

Bestehende Konfiguration überschreiben:

    $ llarpd -f -g

Mit Standardkonfiguration starten:

    $ llarpd

Mit explizitem Konfigurationspfad starten:

    $ llarpd /pfad/zu/llarpd.ini

Standardpfade:

| Benutzer | Datenverzeichnis | Konfigurationsdatei |
| --- | --- | --- |
| root | `/var/lib/llarpd` | `/var/lib/llarpd/llarpd.ini` |
| Nicht-root | `~/.llarpd` | `~/.llarpd/llarpd.ini` |

Das Datenverzeichnis kann über `[router] data-dir=` oder `LLARP_DATA_DIR` überschrieben werden. Das Datenverzeichnis muss beim Laden der Konfiguration bereits existieren.

Beim ersten Start ohne Konfigurationspfad erstellt `llarpd` die Standardkonfiguration, sofern sie noch nicht existiert. Ein explizit angegebener Konfigurationspfad muss bereits vorhanden sein, es sei denn, `-g` wird übergeben.

Eine Bootstrap-Datei wird aus `<data-dir>/bootstrap.signed` geladen, wenn keine anderen Bootstrap-Quellen konfiguriert sind. Ist diese Liste weiterhin leer, werden einkompilierte Fallback-Bootstrap-Daten aus `contrib/bootstrap/` verwendet.

Das Erstellen eines Tunnel-Interfaces erfordert `CAP_NET_ADMIN` (und meist `CAP_NET_BIND_SERVICE` für DNS). Unter Linux kann `cmake --install` diese Capabilities bei `WITH_SETCAP=ON` per `setcap` setzen.

## Relay-Container

Für den Betrieb eines Relays empfiehlt sich der veröffentlichte Container `ghcr.io/majestrate/llarp:latest` (Debian) oder `ghcr.io/majestrate/llarp:latest-alpine` (Alpine), die den [nächtlichen Sicherheits-Rebuilds](docker.md#release-cadence) des `release`-Branches folgen. Siehe [Docker-Images und Release-Kanäle](docker.md) für alle verfügbaren Tags. Eine Beispiel-Compose-Datei ist `contrib/docker/docker-compose.yml`:

    $ docker compose -f contrib/docker/docker-compose.yml up

Setze `LLARP_PUBLIC_IP` vor dem Start auf die öffentliche Adresse des Relays. Das Beispiel gibt UDP-Port 1090 frei und speichert Laufzeitdaten im Volume `data`. Der Container-Entrypoint führt `llarpd -r` aus.

## Distributions-Paketierung <span id="mom-cancel-my-meetings-arch-linux-broke-again" />

Wenn du ein Paket für deine Distribution betreuen möchtest, lass es uns wissen, indem du ein GitHub-Issue eröffnest.

Wir haben ein [IRC-Netzwerk](ircs://irc.lokinet.io/llarp); wenn du planst, diese Software zu paketieren, schau dort gerne ebenfalls vorbei.

Derzeit bieten wir keine offiziellen Distributionspakete an.

Falls bei einem Paket eines Drittanbieters ein Problem auftritt, melde das Problem beim zuständigen Paket-Maintainer und verweise ihn auf unsere GitHub-Issues.
