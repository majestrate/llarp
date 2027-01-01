# Docker Images and Release Channels

Pre-built `llarpd` container images are published to GitHub Container Registry:

```
ghcr.io/majestrate/llarp:<tag>
```

Every published image includes a signed build attestation so you can verify it was built from this repository.

## Why Are Release Channels Rebuilt Every Night?

<span id="release-cadence"></span>

Even when `llarpd` itself has not changed, the operating system and system libraries inside a container image (like Debian or Alpine packages) receive frequent security fixes. Automated and AI-assisted security tools have significantly increased the rate at which new vulnerabilities are found and patched in these base packages.

To make sure those security patches reach running nodes quickly, all three channels (`release`, `stable`, and `dev`) are rebuilt every night at `00:00 UTC` on top of the latest base images. Pulling a nightly channel tag regularly keeps both `llarpd` and its underlying OS packages up to date without waiting for a new LLARP release.

## Image Flavors

Two Linux flavors are published for every channel:

| Flavor | Dockerfile | Base image | Tag prefix |
| --- | --- | --- | --- |
| Debian (default) | `Dockerfile` | `debian:stable-slim` | none, or `debian-` |
| Alpine | `Dockerfile.alpine` | `alpine:latest` | `alpine-` |

Both images run `llarpd -r` (relay mode) by default via `contrib/docker/entrypoint.sh`.

## Which Tag Should I Use?

* **Running a production relay**: Use `latest` (Debian) or `latest-alpine` (Alpine). Both track the nightly rebuilds of the `release` branch, so you get stable LLARP code plus daily OS security updates.
* **Testing upcoming releases (`stable`)**: Use `nightly-stable` (Debian) or `alpine-nightly-stable` (Alpine).
* **Testing bleeding-edge changes (`dev`)**: Use `nightly` / `nightly-dev` / `alpine-nightly` (rebuilt daily), or `dev` / `alpine-dev` (rebuilt on every commit).
* **Do not use `v*` tags in production**: Version tags like `v1.2.3` are frozen snapshots that never receive base-image security rebuilds. They exist only for provenance and verifying source integrity.

## All Channels and Tags

### Latest aliases

These tags always point to the most recent nightly build of the `release` branch:

| Tag | Points to | Flavor |
| --- | --- | --- |
| `latest`, `latest-release` | `nightly-release` | Debian |
| `latest-debian`, `latest-debian-release` | `debian-nightly-release` | Debian |
| `latest-alpine`, `latest-alpine-release` | `alpine-nightly-release` | Alpine |

### Nightly channels

Rebuilt daily at `00:00 UTC` from the latest base images (`.github/workflows/nightly.yaml`):

| Channel | Git branch | Debian tags | Alpine tags |
| --- | --- | --- | --- |
| `release` | `release` | `nightly-release`, `debian-nightly-release`, `latest`, `latest-debian`, `latest-release`, `latest-debian-release` | `alpine-nightly-release`, `latest-alpine`, `latest-alpine-release` |
| `stable` | `stable` | `nightly-stable`, `debian-nightly-stable` | `alpine-nightly-stable` |
| `dev` | `dev` | `nightly`, `nightly-dev`, `debian-nightly`, `debian-nightly-dev` | `alpine-nightly`, `alpine-nightly-dev` |

`nightly` and `debian-nightly` are aliases pointing to the exact same image as `nightly-dev` (and `alpine-nightly` points to the same image as `alpine-nightly-dev`).

### Per-commit and version tags

Built by CI (`.github/workflows/CI.yaml`) whenever code is pushed to `release`, `stable`, `dev`, or a `v*` git tag:

| Trigger | Debian tags | Alpine tags |
| --- | --- | --- |
| Push to `release` | `release`, `debian-release` | `alpine-release` |
| Push to `stable` | `stable`, `debian-stable` | `alpine-stable` |
| Push to `dev` | `dev`, `debian-dev` | `alpine-dev` |
| Git tag `v*` (e.g. `v1.2.3`) | `v1.2.3`, `debian-v1.2.3` | `alpine-v1.2.3` |

> **Note:** `v*` tags (`v*`, `debian-v*`, `alpine-v*`) are **not for production use**. They are never rebuilt after the tag is pushed and are published solely for build provenance and source integrity attestation.

## Running a Relay Container

A sample Docker Compose file is included at `contrib/docker/docker-compose.yml`:

```bash
docker compose -f contrib/docker/docker-compose.yml up -d
```

Set `LLARP_PUBLIC_IP` to your relay's public IP address before starting it. The container listens on UDP port `1090` and stores persistent data in `/data`. To pick up daily security rebuilds, pull the image and restart the container regularly:

```bash
docker compose -f contrib/docker/docker-compose.yml pull
docker compose -f contrib/docker/docker-compose.yml up -d
```
