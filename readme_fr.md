# LLARP

[English](readme.md) [Español](readme_es.md) [Русский](readme_ru.md)

Implémentation open-net sans stake de LLARP (low latency anonymous routing protocol), un protocole de routage en oignon de couche 3.

![nist-free-cryptography](./contrib/llarp-cryptography-branding.svg)

La documentation est publiée sur GitHub Pages : [https://majestrate.github.io/llarp/](https://majestrate.github.io/llarp/).

La documentation du dépôt se trouve dans [`docs/`](docs/readme.md) :

* [Installation et compilation](docs/install.md)
* [Utiliser LLARP](docs/ideal-ux.md)
* [DNS](docs/dns-overview.md)
* [Configurer un exit](docs/exit-setup.md)

## Démarrage rapide

Linux est la plateforme de compilation prise en charge. Voir [docs/install.md](docs/install.md) pour les dépendances et les autres plateformes.

```bash
git clone --recursive https://github.com/majestrate/llarp
cmake -B llarp/build -S llarp -DCMAKE_BUILD_TYPE=Release -DBUILD_SHARED_LIBS=OFF
cmake --build llarp/build -j"$(nproc)"
```

Générez une configuration par défaut et lancez le daemon :

```bash
./llarp/build/daemon/llarpd -g
./llarp/build/daemon/llarpd
```

Pour un utilisateur normal, la configuration par défaut est `~/.llarpd/llarpd.ini`. En root, elle est `/var/lib/llarpd/llarpd.ini`.

Pointez le résolveur DNS du système vers LLARP pour résoudre les noms `.loki` et `.snode`. Voir [docs/ideal-ux.md](docs/ideal-ux.md).

## Builds nightly

Les GitHub Actions nightly publient des images Docker et un artefact `llarpd` statique Linux musl :

[https://github.com/majestrate/llarp/actions/workflows/nightly.yaml](https://github.com/majestrate/llarp/actions/workflows/nightly.yaml)

# Licence

Ce programme est un logiciel libre : vous pouvez le redistribuer et/ou le modifier selon les termes de la Licence Publique Générale GNU telle que publiée par la Free Software Foundation, soit la version 3 de la Licence, soit (au choix) toute version ultérieure.

```
Copyright © 2018-2026 Jeff Becker
Copyright © 2018-2023 The Oxen Project
Copyright © 2018-2020 Rick V. (Historical Windows NT port and portions)
```
