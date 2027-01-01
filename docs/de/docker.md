# Docker-Images und Release-Kanäle

> *Hinweis: Diese Dokumentation wurde automatisch mit Google Gemini Neon Extra übersetzt.*

Vorkompilierte `llarpd`-Container-Images werden in der GitHub Container Registry veröffentlicht:

```
ghcr.io/majestrate/llarp:<tag>
```

Jedes veröffentlichte Image enthält eine signierte Build-Attestierung, sodass du verifizieren kannst, dass es aus diesem Repository gebaut wurde.

## Warum werden Release-Kanäle jede Nacht neu gebaut?

<span id="release-cadence"></span>

Selbst wenn sich `llarpd` selbst nicht geändert hat, erhalten das Betriebssystem und die Systembibliotheken innerhalb eines Container-Images (wie Debian- oder Alpine-Pakete) regelmäßig Sicherheitsupdates. Automatisierte und KI-gestützte Sicherheitswerkzeuge haben die Geschwindigkeit, mit der neue Schwachstellen in diesen Basispaketen entdeckt und behoben werden, deutlich erhöht.

Damit diese Sicherheitsupdates laufende Knoten schnell erreichen, werden alle drei Kanäle (`release`, `stable` und `dev`) jede Nacht um `00:00 UTC` auf Basis der neuesten Basis-Images neu gebaut. Durch regelmäßiges Pullen eines Nightly-Kanal-Tags bleiben sowohl `llarpd` als auch die zugrundeliegenden Betriebssystempakete aktuell, ohne auf ein neues LLARP-Release warten zu müssen.

## Image-Varianten

Für jeden Kanal werden zwei Linux-Varianten veröffentlicht:

| Variante | Dockerfile | Basis-Image | Tag-Präfix |
| --- | --- | --- | --- |
| Debian (Standard) | `Dockerfile` | `debian:stable-slim` | keines, oder `debian-` |
| Alpine | `Dockerfile.alpine` | `alpine:latest` | `alpine-` |

Beide Images starten standardmäßig `llarpd -r` (Relay-Modus) über `contrib/docker/entrypoint.sh`.

## Welches Tag sollte ich verwenden?

* **Produktiv-Relay betreiben**: Verwende `latest` (Debian) oder `latest-alpine` (Alpine). Beide folgen den nächtlichen Rebuilds des `release`-Branches, sodass du stabilen LLARP-Code sowie tägliche OS-Sicherheitsupdates erhältst.
* **Kommende Releases testen (`stable`)**: Verwende `nightly-stable` (Debian) oder `alpine-nightly-stable` (Alpine).
* **Neueste Entwicklungen testen (`dev`)**: Verwende `nightly` / `nightly-dev` / `alpine-nightly` (täglich neu gebaut) oder `dev` / `alpine-dev` (bei jedem Commit neu gebaut).
* **Keine `v*`-Tags in der Produktion verwenden**: Versions-Tags wie `v1.2.3` sind eingefrorene Schnappschüsse, die niemals Sicherheits-Rebuilds des Basis-Images erhalten. Sie dienen ausschließlich der Nachvollziehbarkeit (Provenance) und Prüfung der Quellintegrität.

## Alle Kanäle und Tags

### `latest`-Aliase

Diese Tags verweisen immer auf den neuesten Nightly-Build des `release`-Branches:

| Tag | Verweist auf | Variante |
| --- | --- | --- |
| `latest`, `latest-release` | `nightly-release` | Debian |
| `latest-debian`, `latest-debian-release` | `debian-nightly-release` | Debian |
| `latest-alpine`, `latest-alpine-release` | `alpine-nightly-release` | Alpine |

### Nightly-Kanäle

Täglich um `00:00 UTC` aus den neuesten Basis-Images neu gebaut (`.github/workflows/nightly.yaml`):

| Kanal | Git-Branch | Debian-Tags | Alpine-Tags |
| --- | --- | --- | --- |
| `release` | `release` | `nightly-release`, `debian-nightly-release`, `latest`, `latest-debian`, `latest-release`, `latest-debian-release` | `alpine-nightly-release`, `latest-alpine`, `latest-alpine-release` |
| `stable` | `stable` | `nightly-stable`, `debian-nightly-stable` | `alpine-nightly-stable` |
| `dev` | `dev` | `nightly`, `nightly-dev`, `debian-nightly`, `debian-nightly-dev` | `alpine-nightly`, `alpine-nightly-dev` |

`nightly` und `debian-nightly` sind Aliase, die auf exakt dasselbe Image wie `nightly-dev` verweisen (und `alpine-nightly` verweist auf dasselbe Image wie `alpine-nightly-dev`).

### Per-Commit- und Versions-Tags

Werden von CI (`.github/workflows/CI.yaml`) gebaut, sobald Code auf `release`, `stable`, `dev` oder ein Git-Tag `v*` gepusht wird:

| Auslöser | Debian-Tags | Alpine-Tags |
| --- | --- | --- |
| Push auf `release` | `release`, `debian-release` | `alpine-release` |
| Push auf `stable` | `stable`, `debian-stable` | `alpine-stable` |
| Push auf `dev` | `dev`, `debian-dev` | `alpine-dev` |
| Git-Tag `v*` (z. B. `v1.2.3`) | `v1.2.3`, `debian-v1.2.3` | `alpine-v1.2.3` |

> **Hinweis:** `v*`-Tags (`v*`, `debian-v*`, `alpine-v*`) sind **nicht für den Produktiveinsatz gedacht**. Sie werden nach dem Push des Tags nie wieder neu gebaut und dienen ausschließlich der Build-Provenance und Quellintegritäts-Attestierung.

## Einen Relay-Container ausführen

Eine Beispiel-Docker-Compose-Datei liegt unter `contrib/docker/docker-compose.yml`:

```bash
docker compose -f contrib/docker/docker-compose.yml up -d
```

Setze `LLARP_PUBLIC_IP` vor dem Start auf die öffentliche IP-Adresse deines Relays. Der Container lauscht auf UDP-Port `1090` und speichert persistente Daten in `/data`. Um tägliche Sicherheits-Rebuilds zu übernehmen, pulle das Image und starte den Container regelmäßig neu:

```bash
docker compose -f contrib/docker/docker-compose.yml pull
docker compose -f contrib/docker/docker-compose.yml up -d
```
