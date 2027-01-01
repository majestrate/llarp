# Поддерживаемые платформы

> *Примечание: эта документация была автоматически переведена с помощью Google Gemini Neon Extra.*

Уровень 1:

* [Linux](#linux-install) (amd64/arm64)
* [FreeBSD](#freebsd-install)

Уровень 2:

* [Android](#apk-install) (требуется мейнтейнер)

Официальные сборки не предоставляются для:

* [Windows](#windows-install)
* [MacOS](#macos-install)
* iPhone
* Homebrew

Код VPN-платформы Apple всё ещё присутствует в репозитории, но macOS не является официально поддерживаемой целевой платформой.

# Сборка

Требования для сборки:

* Git
* CMake >= 3.21
* Компилятор с поддержкой C++20
* pkg-config
* libuv
* libsodium >= 1.0.18
* libcrypt / libxcrypt в Linux, если не указано `WITH_LIBCRYPT=OFF` и не выполняется статическая сборка. В Debian и Ubuntu пакет для разработки называется `libcrypt-dev`. CMake также включает `WITH_LIBCRYPT=ON` по умолчанию на macOS.
* automake, autoconf и libtool при использовании `-DBUILD_STATIC_DEPS=ON`

Опционально:

* libsystemd (интеграция с systemd в Linux; CMake включает её при обнаружении libsystemd)
* libjemalloc
* libgeoip
* ninja, ccache

Включённые подмодули предоставляют CLI11, fmt, spdlog и Catch2, если не используются подходящие системные пакеты.

`-DBUILD_STATIC_DEPS=ON` скачивает libuv и libsodium, включает `STATIC_LINK` и отключает systemd, GeoIP, jemalloc и включение libcrypt по умолчанию.

## Linux <span id="linux-install" />

Linux — наиболее полно поддерживаемая платформа. Собирайте из исходников через git.

В Debian установите следующие пакеты:

    $ sudo apt install build-essential cmake git pkg-config automake autoconf libtool libuv1-dev libsodium-dev libcrypt-dev libsystemd-dev libgeoip-dev libjemalloc-dev

Клонируйте git-репозиторий и выполните сборку:

    $ git clone --recursive https://github.com/majestrate/llarp
    $ cmake -B llarp/build -S llarp -DCMAKE_BUILD_TYPE=Release -DBUILD_SHARED_LIBS=OFF
    $ cmake --build llarp/build -j$(nproc)

Если системные libuv или libsodium отсутствуют, CMake может скачать и собрать их:

    $ cmake -B llarp/build -S llarp -DCMAKE_BUILD_TYPE=Release -DBUILD_STATIC_DEPS=ON

Для переносимых не-нативных сборок под процессоры `x86-64-v3` (AVX2/FMA/BMI2) передайте `-DNATIVE_BUILD=OFF -DWITH_X86_64_V3=ON`.

Чтобы установить бинарный файл:

    $ sudo cmake --install llarp/build

В Linux по умолчанию включено `WITH_SETCAP=ON`. При установке выполняется `setcap cap_net_admin,cap_net_bind_service=+eip` для `llarpd`. Если `setcap` отсутствует, CMake пропустит установку бинарного файла, если вы не укажете `-DWITH_SETCAP=OFF`.

Пример юнита systemd находится в `contrib/systemd/llarp.service`. Этот юнит работает от имени пользователя `_llarp`.

### Модульные тесты

    $ cmake -B llarp/build -S llarp -DCMAKE_BUILD_TYPE=Debug -DWITH_TESTS=ON
    $ cmake --build llarp/build -j$(nproc)
    $ cmake --build llarp/build --target check

### Docker

Инициализируйте подмодули перед сборкой образов:

    $ git submodule update --init --recursive
    $ docker build -t llarp .
    $ docker build -t llarp:alpine -f Dockerfile.alpine .
    $ docker build -t llarp:testnet -f Dockerfile.testnet .

Образ Debian собирается с настройкой libcrypt по умолчанию для Linux. Образ Alpine передаёт `-DWITH_LIBCRYPT=OFF`. Оба продакшен-образа запускают `contrib/docker/entrypoint.sh`, который вызывает `llarpd -r`. `Dockerfile.testnet` собирает локальный testnet-вариант с инструментами сетевой диагностики и бенчмаркинга и скриптом `contrib/docker/testnet/entrypoint.sh` для использования с `contrib/docker/testnet/docker-compose.yml`.

## FreeBSD <span id="freebsd-install" />

Во FreeBSD сейчас нет кода VPN-платформы. Демон можно собрать, но создание туннельного интерфейса завершится ошибкой при запуске.

    $ pkg install cmake git pkgconf libuv libsodium
    $ git clone --recursive https://github.com/majestrate/llarp
    $ cmake -B llarp/build -S llarp -DCMAKE_BUILD_TYPE=Release
    $ cmake --build llarp/build -j$(sysctl -n hw.ncpu)

установка (root):

    # cmake --install llarp/build

## Windows / MacOS / Android <span id="windows-install" />  <span id="macos-install" /> <span id="apk-install" />

Официальные сборки для Windows и macOS прекращены.

Сборке Android APK требуется мейнтейнер. В репозитории всё ещё есть исходники Android VPN и JNI в каталогах `llarp/vpn/` и `jni/`.

## Запуск

Бинарный файл демона — `llarpd`.

Создать клиентскую конфигурацию по умолчанию и выйти:

    $ llarpd -g

Создать конфигурацию relay/роутера:

    $ llarpd -r -g

Перезаписать существующую конфигурацию:

    $ llarpd -f -g

Запустить с конфигурацией по умолчанию:

    $ llarpd

Запустить с явным путём к конфигурации:

    $ llarpd /path/to/llarpd.ini

Пути по умолчанию:

| Пользователь | Каталог данных | Файл конфигурации |
| --- | --- | --- |
| root | `/var/lib/llarpd` | `/var/lib/llarpd/llarpd.ini` |
| обычный пользователь | `~/.llarpd` | `~/.llarpd/llarpd.ini` |

Каталог данных можно переопределить через `[router] data-dir=` или `LLARP_DATA_DIR`. Каталог данных должен уже существовать при загрузке конфигурации.

При первом запуске без указания пути к конфигурации `llarpd` создаёт конфигурацию по умолчанию, если её ещё нет. Явно указанный файл конфигурации должен уже существовать, если только не передан флаг `-g`.

Файл bootstrap загружается из `<data-dir>/bootstrap.signed`, если другие источники bootstrap не настроены. Если этот список всё ещё пуст, используются встроенные резервные bootstrap-данные из `contrib/bootstrap/`.

Для создания туннельного интерфейса требуются права `CAP_NET_ADMIN` (и обычно `CAP_NET_BIND_SERVICE` для DNS). В Linux команда `cmake --install` может назначить эти capabilities через `setcap` при `WITH_SETCAP=ON`.

## Контейнеры relay

Рекомендуемый способ развёртывания relay — опубликованный контейнер `ghcr.io/majestrate/llarp:latest` (Debian) или `ghcr.io/majestrate/llarp:latest-alpine` (Alpine), которые отслеживают [ночные пересборки безопасности](docker.md#release-cadence) ветки `release`. Все доступные теги описаны в [Docker-образы и каналы релизов](docker.md). Пример файла Compose находится в `contrib/docker/docker-compose.yml`:

    $ docker compose -f contrib/docker/docker-compose.yml up

Перед запуском задайте `LLARP_PUBLIC_IP` равным публичному адресу relay. Пример пробрасывает UDP-порт 1090 и сохраняет рабочие данные в томе `data`. Точка входа контейнера запускает `llarpd -r`.

## Пакеты для дистрибутивов <span id="mom-cancel-my-meetings-arch-linux-broke-again" />

Если вы хотите поддерживать пакет для вашего дистрибутива, сообщите нам, открыв issue на GitHub.

У нас есть [IRC-сеть](ircs://irc.lokinet.io/llarp); если планируете собирать пакеты этого ПО, заходите и туда.

На данный момент официальных пакетов для дистрибутивов нет.

Если вы столкнулись с проблемой в стороннем пакете, сообщите о ней мейнтейнеру этого пакета и направьте его в наши GitHub issues.
