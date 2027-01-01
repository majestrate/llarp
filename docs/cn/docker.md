# Docker 镜像与发布通道

> *注意：本文档使用 Google Gemini Neon Extra 自动翻译。*

预构建的 `llarpd` 容器镜像发布在 GitHub Container Registry 上：

```
ghcr.io/majestrate/llarp:<tag>
```

每个已发布的镜像都附带已签名的构建证明（attestation），以便你验证它确实由本仓库构建。

## 为什么发布通道每晚都会重新构建？

<span id="release-cadence"></span>

即使 `llarpd` 本身没有变动，容器镜像内部的操作系统与系统库（如 Debian 或 Alpine 软件包）仍会频繁收到安全修复。自动化及 AI 辅助安全工具已经大幅提高了在这些基础软件包中发现并修复新漏洞的速度。

为了确保这些安全补丁能尽快送达正在运行的节点，全部三个通道（`release`、`stable` 和 `dev`）都会在每天 `00:00 UTC` 基于最新的基础镜像重新构建。定期拉取 nightly 通道标签即可同时保持 `llarpd` 及其底层操作系统软件包处于最新状态，而无需等待新的 LLARP 正式发布。

## 镜像变体

每个通道都会发布两种 Linux 变体：

| 变体 | Dockerfile | 基础镜像 | 标签前缀 |
| --- | --- | --- | --- |
| Debian（默认） | `Dockerfile` | `debian:stable-slim` | 无，或 `debian-` |
| Alpine | `Dockerfile.alpine` | `alpine:latest` | `alpine-` |

两种镜像默认均通过 `contrib/docker/entrypoint.sh` 运行 `llarpd -r`（中继模式）。

## 应该使用哪个标签？

* **运行生产环境中继节点**：使用 `latest`（Debian）或 `latest-alpine`（Alpine）。两者均追踪 `release` 分支的每晚重建，让你同时获得稳定的 LLARP 代码和每日操作系统安全更新。
* **测试即将发布的版本（`stable`）**：使用 `nightly-stable`（Debian）或 `alpine-nightly-stable`（Alpine）。
* **测试最新开发改动（`dev`）**：使用 `nightly` / `nightly-dev` / `alpine-nightly`（每日重建），或 `dev` / `alpine-dev`（每次提交重建）。
* **切勿在生产环境中使用 `v*` 标签**：诸如 `v1.2.3` 之类的版本标签是冻结快照，永远不会收到基础镜像的安全重建。它们仅用于来源追溯和源码完整性校验。

## 所有通道与标签

### `latest` 别名

这些标签始终指向 `release` 分支最新的每晚构建：

| 标签 | 指向 | 变体 |
| --- | --- | --- |
| `latest`, `latest-release` | `nightly-release` | Debian |
| `latest-debian`, `latest-debian-release` | `debian-nightly-release` | Debian |
| `latest-alpine`, `latest-alpine-release` | `alpine-nightly-release` | Alpine |

### Nightly 通道

每天 `00:00 UTC` 基于最新基础镜像重新构建（`.github/workflows/nightly.yaml`）：

| 通道 | Git 分支 | Debian 标签 | Alpine 标签 |
| --- | --- | --- | --- |
| `release` | `release` | `nightly-release`, `debian-nightly-release`, `latest`, `latest-debian`, `latest-release`, `latest-debian-release` | `alpine-nightly-release`, `latest-alpine`, `latest-alpine-release` |
| `stable` | `stable` | `nightly-stable`, `debian-nightly-stable` | `alpine-nightly-stable` |
| `dev` | `dev` | `nightly`, `nightly-dev`, `debian-nightly`, `debian-nightly-dev` | `alpine-nightly`, `alpine-nightly-dev` |

`nightly` 和 `debian-nightly` 是指向与 `nightly-dev` 完全相同镜像的别名（`alpine-nightly` 则指向与 `alpine-nightly-dev` 相同的镜像）。

### 每次提交与版本标签

每当代码推送到 `release`、`stable`、`dev` 或 `v*` git 标签时由 CI（`.github/workflows/CI.yaml`）构建：

| 触发条件 | Debian 标签 | Alpine 标签 |
| --- | --- | --- |
| 推送至 `release` | `release`, `debian-release` | `alpine-release` |
| 推送至 `stable` | `stable`, `debian-stable` | `alpine-stable` |
| 推送至 `dev` | `dev`, `debian-dev` | `alpine-dev` |
| Git 标签 `v*`（如 `v1.2.3`） | `v1.2.3`, `debian-v1.2.3` | `alpine-v1.2.3` |

> **注意：** `v*` 标签（`v*`、`debian-v*`、`alpine-v*`）**不适合生产使用**。标签推送后绝不会重新构建，发布它们仅用于构建来源证明和源码完整性验证。

## 运行中继容器

`contrib/docker/docker-compose.yml` 提供了一个示例 Docker Compose 文件：

```bash
docker compose -f contrib/docker/docker-compose.yml up -d
```

启动前请将 `LLARP_PUBLIC_IP` 设置为中继节点的公网 IP 地址。容器监听 UDP 端口 `1090`，并将持久化数据存储在 `/data`。为获取每日安全重建，请定期拉取镜像并重启容器：

```bash
docker compose -f contrib/docker/docker-compose.yml pull
docker compose -f contrib/docker/docker-compose.yml up -d
```
