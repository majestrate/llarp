# LLARP

[English](readme.md) [Français](readme_fr.md) [Русский](readme_ru.md)

Implementación de red abierta y sin stake de LLARP (low latency anonymous routing protocol), un protocolo de enrutado onion de capa 3.

![nist-free-cryptography](./contrib/llarp-cryptography-branding.svg)

La documentación está en GitHub Pages: [https://majestrate.github.io/llarp/](https://majestrate.github.io/llarp/).

La documentación del repositorio está en [`docs/`](docs/readme.md):

* [Instalación y compilación](docs/install.md)
* [Cómo usar LLARP](docs/ideal-ux.md)
* [DNS](docs/dns-overview.md)
* [Configurar un exit](docs/exit-setup.md)

## Inicio rápido

Linux es la plataforma de compilación soportada. Consulte [docs/install.md](docs/install.md) para dependencias y otras plataformas.

```bash
git clone --recursive https://github.com/majestrate/llarp
cmake -B llarp/build -S llarp -DCMAKE_BUILD_TYPE=Release -DBUILD_SHARED_LIBS=OFF
cmake --build llarp/build -j"$(nproc)"
```

Genere una configuración por defecto y ejecute el daemon:

```bash
./llarp/build/daemon/llarpd -g
./llarp/build/daemon/llarpd
```

Como usuario normal, la configuración por defecto está en `~/.llarpd/llarpd.ini`. Como root está en `/var/lib/llarpd/llarpd.ini`.

Apunte el resolvedor DNS del sistema a LLARP para resolver nombres `.loki` y `.snode`. Vea [docs/ideal-ux.md](docs/ideal-ux.md).

## Compilaciones nightly

Las GitHub Actions nightly publican imágenes Docker y un artefacto estático `llarpd` para Linux musl:

[https://github.com/majestrate/llarp/actions/workflows/nightly.yaml](https://github.com/majestrate/llarp/actions/workflows/nightly.yaml)

# Licencia

Este programa es software libre: usted puede redistribuirlo y/o modificarlo bajo los términos de la Licencia Pública General de GNU publicada por la Free Software Foundation, ya sea la versión 3 de la Licencia o (a su elección) cualquier versión posterior.

```
Copyright © 2018-2026 Jeff Becker
Copyright © 2018-2023 The Oxen Project
Copyright © 2018-2020 Rick V. (Historical Windows NT port and portions)
```
