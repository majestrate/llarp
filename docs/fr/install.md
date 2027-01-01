# Plateformes prises en charge

> *Remarque : Cette documentation a été traduite automatiquement à l'aide de Google Gemini Neon Extra.*

Niveau 1 :

* [Linux](#linux-install) (amd64/arm64)
* [FreeBSD](#freebsd-install)

Niveau 2 :

* [Android](#apk-install) (mainteneur recherché)

Aucune compilation officielle n'est fournie pour :

* [Windows](#windows-install)
* [MacOS](#macos-install)
* iPhone
* Homebrew

Le code de la plateforme VPN Apple existe toujours dans le dépôt, mais macOS n'est pas une cible officielle de publication.

# Compilation

Prérequis de compilation :

* Git
* CMake >= 3.21
* Un compilateur compatible C++20
* pkg-config
* libuv
* libsodium >= 1.0.18
* libcrypt / libxcrypt sous Linux, sauf avec `WITH_LIBCRYPT=OFF` ou une compilation statique. Sur Debian et Ubuntu le paquet de développement est `libcrypt-dev`. CMake active également `WITH_LIBCRYPT=ON` par défaut sur macOS.
* automake, autoconf et libtool lors de l'utilisation de `-DBUILD_STATIC_DEPS=ON`

Optionnels :

* libsystemd (intégration systemd sous Linux ; CMake l'active lorsque libsystemd est détecté)
* libjemalloc
* libgeoip
* ninja, ccache

Les sous-modules inclus fournissent CLI11, fmt, spdlog et Catch2 lorsque des paquets système appropriés ne sont pas utilisés.

`-DBUILD_STATIC_DEPS=ON` télécharge libuv et libsodium, active `STATIC_LINK` et désactive systemd, GeoIP, jemalloc ainsi que la valeur par défaut de libcrypt.

## Linux <span id="linux-install" />

Linux est la plateforme la mieux prise en charge. Compilez depuis les sources via git.

Sur Debian, installez les paquets suivants :

    $ sudo apt install build-essential cmake git pkg-config automake autoconf libtool libuv1-dev libsodium-dev libcrypt-dev libsystemd-dev libgeoip-dev libjemalloc-dev

Clonez le dépôt git et compilez :

    $ git clone --recursive https://github.com/majestrate/llarp
    $ cmake -B llarp/build -S llarp -DCMAKE_BUILD_TYPE=Release -DBUILD_SHARED_LIBS=OFF
    $ cmake --build llarp/build -j$(nproc)

Si libuv ou libsodium sont absents du système, CMake peut les télécharger et les compiler :

    $ cmake -B llarp/build -S llarp -DCMAKE_BUILD_TYPE=Release -DBUILD_STATIC_DEPS=ON

Pour des compilations portables non natives ciblant les processeurs `x86-64-v3` (AVX2/FMA/BMI2), passez `-DNATIVE_BUILD=OFF -DWITH_X86_64_V3=ON`.

Pour installer le binaire :

    $ sudo cmake --install llarp/build

Sous Linux, `WITH_SETCAP=ON` est activé par défaut. L'installation exécute alors `setcap cap_net_admin,cap_net_bind_service=+eip` sur `llarpd`. Si `setcap` est absent, CMake ignore l'installation du binaire sauf si vous passez `-DWITH_SETCAP=OFF`.

Un exemple d'unité systemd se trouve dans `contrib/systemd/llarp.service`. Cette unité s'exécute sous l'utilisateur `_llarp`.

### Tests unitaires

    $ cmake -B llarp/build -S llarp -DCMAKE_BUILD_TYPE=Debug -DWITH_TESTS=ON
    $ cmake --build llarp/build -j$(nproc)
    $ cmake --build llarp/build --target check

### Docker

Initialisez les sous-modules avant de construire les images :

    $ git submodule update --init --recursive
    $ docker build -t llarp .
    $ docker build -t llarp:alpine -f Dockerfile.alpine .
    $ docker build -t llarp:testnet -f Dockerfile.testnet .

L'image Debian compile avec le paramètre libcrypt par défaut sous Linux. L'image Alpine passe `-DWITH_LIBCRYPT=OFF`. Les deux images de production lancent `contrib/docker/entrypoint.sh`, qui exécute `llarpd -r`. `Dockerfile.testnet` construit la variante testnet locale avec des outils de diagnostic/benchmarking réseau et `contrib/docker/testnet/entrypoint.sh` pour une utilisation avec `contrib/docker/testnet/docker-compose.yml`.

## FreeBSD <span id="freebsd-install" />

FreeBSD ne dispose actuellement pas de code de plateforme VPN. Le daemon peut être compilé, mais la création d'une interface tunnel échouera à l'exécution.

    $ pkg install cmake git pkgconf libuv libsodium
    $ git clone --recursive https://github.com/majestrate/llarp
    $ cmake -B llarp/build -S llarp -DCMAKE_BUILD_TYPE=Release
    $ cmake --build llarp/build -j$(sysctl -n hw.ncpu)

installation (root) :

    # cmake --install llarp/build

## Windows / MacOS / Android <span id="windows-install" />  <span id="macos-install" /> <span id="apk-install" />

Les compilations officielles pour Windows et macOS ont été arrêtées.

La compilation de l'APK Android a besoin d'un mainteneur. Le dépôt contient toujours les sources VPN et JNI Android dans `llarp/vpn/` et `jni/`.

## Exécution

Le binaire du daemon est `llarpd`.

Générer une configuration client par défaut et quitter :

    $ llarpd -g

Générer une configuration de relay/router :

    $ llarpd -r -g

Écraser une configuration existante :

    $ llarpd -f -g

Exécuter avec la configuration par défaut :

    $ llarpd

Exécuter avec un chemin de configuration explicite :

    $ llarpd /chemin/vers/llarpd.ini

Chemins par défaut :

| Utilisateur | Répertoire de données | Fichier de configuration |
| --- | --- | --- |
| root | `/var/lib/llarpd` | `/var/lib/llarpd/llarpd.ini` |
| non-root | `~/.llarpd` | `~/.llarpd/llarpd.ini` |

Remplacez le répertoire de données avec `[router] data-dir=` ou `LLARP_DATA_DIR`. Le répertoire de données doit déjà exister lors du chargement de la configuration.

Lors du premier démarrage sans chemin de configuration, `llarpd` crée la configuration par défaut si elle n'existe pas encore. Un chemin de configuration explicite doit déjà exister sauf si vous passez `-g`.

Un fichier bootstrap est chargé depuis `<data-dir>/bootstrap.signed` lorsqu'aucune autre source bootstrap n'est configurée. Si cette liste reste vide, les données bootstrap de secours compilées depuis `contrib/bootstrap/` sont utilisées.

La création d'une interface tunnel nécessite `CAP_NET_ADMIN` (et généralement `CAP_NET_BIND_SERVICE` pour le DNS). Sous Linux, `cmake --install` peut appliquer ces capacités avec `setcap` lorsque `WITH_SETCAP=ON`.

## Conteneurs relay

Le déploiement de relay recommandé utilise le conteneur publié `ghcr.io/majestrate/llarp:latest` (Debian) ou `ghcr.io/majestrate/llarp:latest-alpine` (Alpine), qui suivent les [reconstructions nocturnes de sécurité](docker.md#release-cadence) de la branche `release`. Consultez [Images Docker et canaux de publication](docker.md) pour tous les tags disponibles. Un fichier Compose d'exemple est disponible dans `contrib/docker/docker-compose.yml` :

    $ docker compose -f contrib/docker/docker-compose.yml up

Définissez `LLARP_PUBLIC_IP` avec l'adresse publique du relay avant de le démarrer. L'exemple publie le port UDP 1090 et stocke les données d'exécution dans le volume `data`. L'entrypoint du conteneur exécute `llarpd -r`.

## Empaquetage pour distributions <span id="mom-cancel-my-meetings-arch-linux-broke-again" />

Si vous souhaitez maintenir un paquet pour votre distribution, faites-le-nous savoir en ouvrant une issue sur GitHub.

Nous disposons d'un [réseau IRC](ircs://irc.lokinet.io/llarp) ; si vous prévoyez d'empaqueter ce logiciel, rejoignez-nous également là-bas.

Nous ne proposons actuellement aucun paquet de distribution officiel.

Si vous rencontrez un problème avec un paquet maintenu par un tiers, ouvrez un ticket auprès du mainteneur de ce paquet et redirigez-le vers nos issues GitHub.
