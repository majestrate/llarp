# LLARP

[English](readme.md) [Español](readme_es.md) [Français](readme_fr.md)

Реализация открытой сети LLARP без стейкинга (low latency anonymous routing protocol), протокола луковой маршрутизации третьего уровня.

![nist-free-cryptography](./contrib/llarp-cryptography-branding.svg)

Документация опубликована на GitHub Pages: [https://majestrate.github.io/llarp/](https://majestrate.github.io/llarp/).

Документация в репозитории находится в [`docs/`](docs/readme.md):

* [Установка и сборка](docs/install.md)
* [Как пользоваться LLARP](docs/ideal-ux.md)
* [DNS](docs/dns-overview.md)
* [Настройка exit](docs/exit-setup.md)

## Быстрый старт

Linux — поддерживаемая платформа сборки. Зависимости и другие платформы описаны в [docs/install.md](docs/install.md).

```bash
git clone --recursive https://github.com/majestrate/llarp
cmake -B llarp/build -S llarp -DCMAKE_BUILD_TYPE=Release -DBUILD_SHARED_LIBS=OFF
cmake --build llarp/build -j"$(nproc)"
```

Создайте конфигурацию по умолчанию и запустите демон:

```bash
./llarp/build/daemon/llarpd -g
./llarp/build/daemon/llarpd
```

Для обычного пользователя конфигурация по умолчанию находится в `~/.llarpd/llarpd.ini`. Для root — в `/var/lib/llarpd/llarpd.ini`.

Направьте системный DNS-резолвер на LLARP, чтобы разрешать имена `.loki` и `.snode`. См. [docs/ideal-ux.md](docs/ideal-ux.md).

## Ночные сборки

Ночные GitHub Actions публикуют Docker-образы и статический артефакт `llarpd` для Linux musl:

[https://github.com/majestrate/llarp/actions/workflows/nightly.yaml](https://github.com/majestrate/llarp/actions/workflows/nightly.yaml)

# Лицензия

Эта программа является свободным программным обеспечением: вы можете распространять и/или изменять её на условиях GNU General Public License, опубликованной Free Software Foundation, либо версии 3 лицензии, либо (по вашему выбору) любой более поздней версии.

```
Copyright © 2018-2026 Jeff Becker
Copyright © 2018-2023 The Oxen Project
Copyright © 2018-2020 Rick V. (Historical Windows NT port and portions)
```
