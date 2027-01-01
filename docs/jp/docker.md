# Docker イメージとリリースチャンネル

> *注: このドキュメントは Google Gemini Neon Extra を使用して自動翻訳されています。*

ビルド済みの `llarpd` コンテナイメージは GitHub Container Registry に公開されています:

```
ghcr.io/majestrate/llarp:<tag>
```

公開されるすべてのイメージには署名付きビルド証明（attestation）が含まれており、このリポジトリからビルドされたことを検証できます。

## なぜリリースチャンネルは毎晩リビルドされるのか？

<span id="release-cadence"></span>

`llarpd` 自体に変更がなくても、コンテナイメージ内の OS やシステムライブラリ（Debian や Alpine パッケージなど）にはセキュリティ修正が頻繁に配信されます。自動化ツールや AI 支援セキュリティツールにより、これらのベースパッケージで新たな脆弱性が発見・修正されるペースは大幅に上がっています。

これらのセキュリティパッチを稼働中のノードへ素早く届けるため、3 つのチャンネル（`release`、`stable`、`dev`）すべてを毎日 `00:00 UTC` に最新のベースイメージ上でリビルドしています。nightly チャンネルタグを定期的に pull することで、LLARP の新しいリリースを待たずに `llarpd` と基盤 OS パッケージの両方を最新に保てます。

## イメージフレーバー

各チャンネルで 2 種類の Linux フレーバーを公開しています:

| フレーバー | Dockerfile | ベースイメージ | タグ接頭辞 |
| --- | --- | --- | --- |
| Debian（デフォルト） | `Dockerfile` | `debian:stable-slim` | なし、または `debian-` |
| Alpine | `Dockerfile.alpine` | `alpine:latest` | `alpine-` |

どちらのイメージもデフォルトでは `contrib/docker/entrypoint.sh` 経由で `llarpd -r`（リレーモード）を実行します。

## どのタグを使うべきか？

* **本番リレーの運用**: `latest`（Debian）または `latest-alpine`（Alpine）を使用してください。どちらも `release` ブランチの毎晩のリビルドを追跡するため、安定した LLARP コードと毎日の OS セキュリティ更新を両方得られます。
* **次期リリースのテスト（`stable`）**: `nightly-stable`（Debian）または `alpine-nightly-stable`（Alpine）を使用してください。
* **最新の開発変更のテスト（`dev`）**: `nightly` / `nightly-dev` / `alpine-nightly`（毎日リビルド）、または `dev` / `alpine-dev`（コミットごとにリビルド）を使用してください。
* **本番環境で `v*` タグを使用しないでください**: `v1.2.3` のようなバージョンタグは凍結スナップショットであり、ベースイメージのセキュリティリビルドは行われません。ビルド由来（provenance）とソース整合性の検証専用です。

## すべてのチャンネルとタグ

### `latest` エイリアス

以下のタグは常に `release` ブランチの最新 nightly ビルドを指します:

| タグ | 参照先 | フレーバー |
| --- | --- | --- |
| `latest`, `latest-release` | `nightly-release` | Debian |
| `latest-debian`, `latest-debian-release` | `debian-nightly-release` | Debian |
| `latest-alpine`, `latest-alpine-release` | `alpine-nightly-release` | Alpine |

### Nightly チャンネル

毎日 `00:00 UTC` に最新のベースイメージからリビルドされます（`.github/workflows/nightly.yaml`）:

| チャンネル | Git ブランチ | Debian タグ | Alpine タグ |
| --- | --- | --- | --- |
| `release` | `release` | `nightly-release`, `debian-nightly-release`, `latest`, `latest-debian`, `latest-release`, `latest-debian-release` | `alpine-nightly-release`, `latest-alpine`, `latest-alpine-release` |
| `stable` | `stable` | `nightly-stable`, `debian-nightly-stable` | `alpine-nightly-stable` |
| `dev` | `dev` | `nightly`, `nightly-dev`, `debian-nightly`, `debian-nightly-dev` | `alpine-nightly`, `alpine-nightly-dev` |

`nightly` と `debian-nightly` は `nightly-dev` と全く同じイメージを指すエイリアスです（`alpine-nightly` も `alpine-nightly-dev` と同じイメージを指します）。

### コミット単位およびバージョンタグ

`release`、`stable`、`dev` への push、または `v*` git タグの作成時に CI（`.github/workflows/CI.yaml`）がビルドします:

| トリガー | Debian タグ | Alpine タグ |
| --- | --- | --- |
| `release` への push | `release`, `debian-release` | `alpine-release` |
| `stable` への push | `stable`, `debian-stable` | `alpine-stable` |
| `dev` への push | `dev`, `debian-dev` | `alpine-dev` |
| Git タグ `v*`（例: `v1.2.3`） | `v1.2.3`, `debian-v1.2.3` | `alpine-v1.2.3` |

> **注意:** `v*` タグ（`v*`、`debian-v*`、`alpine-v*`）は **本番利用向けではありません**。タグの push 後に再ビルドされることはなく、ビルド由来の証明とソース整合性検証のみを目的として公開されています。

## リレーコンテナの実行

サンプルの Docker Compose ファイルが `contrib/docker/docker-compose.yml` にあります:

```bash
docker compose -f contrib/docker/docker-compose.yml up -d
```

起動前に `LLARP_PUBLIC_IP` にリレーのパブリック IP アドレスを設定してください。コンテナは UDP ポート `1090` で待ち受け、永続データを `/data` に保存します。毎日のセキュリティリビルドを取り込むため、定期的にイメージを pull してコンテナを再起動してください:

```bash
docker compose -f contrib/docker/docker-compose.yml pull
docker compose -f contrib/docker/docker-compose.yml up -d
```
