# LLARP

The stakeless open-net implementation of LLARP (low latency anonymous routing protocol), a layer 3 onion routing protocol.

![nist-free-cryptography](./contrib/llarp-cryptography-branding.svg)

Documentation is hosted on GitHub Pages: [https://majestrate.github.io/llarp/](https://majestrate.github.io/llarp/).

In-tree docs live in [`docs/`](docs/readme.md):

* [Docker images and release channels](docs/docker.md)
* [Install and build](docs/install.md)
* [How to use LLARP](docs/ideal-ux.md)
* [DNS](docs/dns-overview.md)
* [Exit setup](docs/exit-setup.md)
* [Project structure](docs/project-structure.md)

## Quick start

Linux is the supported build platform. See [docs/install.md](docs/install.md) for dependencies and other platforms.

```bash
git clone --recursive https://github.com/majestrate/llarp
cmake -B llarp/build -S llarp -DCMAKE_BUILD_TYPE=Release -DBUILD_SHARED_LIBS=OFF
cmake --build llarp/build -j"$(nproc)"
```

Generate a default config and run the daemon:

```bash
./llarp/build/daemon/llarpd -g
./llarp/build/daemon/llarpd
```

As a non-root user the default config path is `~/.llarpd/llarpd.ini`. As root it is `/var/lib/llarpd/llarpd.ini`.

Point the system DNS resolver at LLARP, then map `.loki` and `.snode` names through that resolver. See [docs/ideal-ux.md](docs/ideal-ux.md).

## Nightly builds

Nightly GitHub Actions builds publish Docker images and Linux musl static `llarpd` artifacts (`x86-64` and `x86-64-v3`):

[https://github.com/majestrate/llarp/actions/workflows/nightly.yaml](https://github.com/majestrate/llarp/actions/workflows/nightly.yaml)

# License

This program is free software: you can redistribute it and/or modify
it under the terms of the GNU General Public License as published by
the Free Software Foundation, either version 3 of the License, or
(at your option) any later version.

```
Copyright © 2018-2026 Jeff Becker
Copyright © 2018-2023 The Oxen Project
Copyright © 2018-2020 Rick V. (Historical Windows NT port and portions)
```
