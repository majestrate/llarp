# Images Docker et canaux de publication

> *Remarque : Cette documentation a été traduite automatiquement à l'aide de Google Gemini Neon Extra.*

Des images de conteneur `llarpd` précompilées sont publiées sur GitHub Container Registry :

```
ghcr.io/majestrate/llarp:<tag>
```

Chaque image publiée inclut une attestation de build signée afin que vous puissiez vérifier qu'elle a bien été compilée à partir de ce dépôt.

## Pourquoi les canaux de publication sont-ils reconstruits chaque nuit ?

<span id="release-cadence"></span>

Même lorsque `llarpd` lui-même n'a pas changé, le système d'exploitation et les bibliothèques système à l'intérieur d'une image de conteneur (comme les paquets Debian ou Alpine) reçoivent fréquemment des correctifs de sécurité. Les outils de sécurité automatisés et assistés par IA ont considérablement augmenté la cadence à laquelle de nouvelles vulnérabilités sont découvertes et corrigées dans ces paquets de base.

Pour que ces correctifs de sécurité atteignent rapidement les nœuds en cours d'exécution, les trois canaux (`release`, `stable` et `dev`) sont reconstruits chaque nuit à `00:00 UTC` à partir des images de base les plus récentes. Récupérer régulièrement un tag de canal nightly maintient à jour à la fois `llarpd` et les paquets du système d'exploitation sous-jacent sans attendre une nouvelle version de LLARP.

## Variantes d'images

Deux variantes Linux sont publiées pour chaque canal :

| Variante | Dockerfile | Image de base | Préfixe de tag |
| --- | --- | --- | --- |
| Debian (par défaut) | `Dockerfile` | `debian:stable-slim` | aucun, ou `debian-` |
| Alpine | `Dockerfile.alpine` | `alpine:latest` | `alpine-` |

Les deux images exécutent `llarpd -r` (mode relay) par défaut via `contrib/docker/entrypoint.sh`.

## Quel tag dois-je utiliser ?

* **Exécuter un relay en production** : Utilisez `latest` (Debian) ou `latest-alpine` (Alpine). Les deux suivent les reconstructions nocturnes de la branche `release`, vous offrant un code LLARP stable et des mises à jour de sécurité quotidiennes du système.
* **Tester les prochaines versions (`stable`)** : Utilisez `nightly-stable` (Debian) ou `alpine-nightly-stable` (Alpine).
* **Tester les tout derniers changements (`dev`)** : Utilisez `nightly` / `nightly-dev` / `alpine-nightly` (reconstruits chaque jour), ou `dev` / `alpine-dev` (reconstruits à chaque commit).
* **N'utilisez pas les tags `v*` en production** : Les tags de version comme `v1.2.3` sont des instantanés figés qui ne reçoivent jamais de reconstructions de sécurité de l'image de base. Ils n'existent que pour la provenance et la vérification d'intégrité des sources.

## Tous les canaux et tags

### Alias `latest`

Ces tags pointent toujours vers le build nocturne le plus récent de la branche `release` :

| Tag | Pointe vers | Variante |
| --- | --- | --- |
| `latest`, `latest-release` | `nightly-release` | Debian |
| `latest-debian`, `latest-debian-release` | `debian-nightly-release` | Debian |
| `latest-alpine`, `latest-alpine-release` | `alpine-nightly-release` | Alpine |

### Canaux nightly

Reconstruits chaque jour à `00:00 UTC` à partir des images de base les plus récentes (`.github/workflows/nightly.yaml`) :

| Canal | Branche git | Tags Debian | Tags Alpine |
| --- | --- | --- | --- |
| `release` | `release` | `nightly-release`, `debian-nightly-release`, `latest`, `latest-debian`, `latest-release`, `latest-debian-release` | `alpine-nightly-release`, `latest-alpine`, `latest-alpine-release` |
| `stable` | `stable` | `nightly-stable`, `debian-nightly-stable` | `alpine-nightly-stable` |
| `dev` | `dev` | `nightly`, `nightly-dev`, `debian-nightly`, `debian-nightly-dev` | `alpine-nightly`, `alpine-nightly-dev` |

`nightly` et `debian-nightly` sont des alias pointant exactement vers la même image que `nightly-dev` (et `alpine-nightly` pointe vers la même image que `alpine-nightly-dev`).

### Tags par commit et de version

Construits par la CI (`.github/workflows/CI.yaml`) dès que du code est poussé sur `release`, `stable`, `dev` ou sur un tag git `v*` :

| Déclencheur | Tags Debian | Tags Alpine |
| --- | --- | --- |
| Push sur `release` | `release`, `debian-release` | `alpine-release` |
| Push sur `stable` | `stable`, `debian-stable` | `alpine-stable` |
| Push sur `dev` | `dev`, `debian-dev` | `alpine-dev` |
| Tag git `v*` (ex. `v1.2.3`) | `v1.2.3`, `debian-v1.2.3` | `alpine-v1.2.3` |

> **Remarque :** Les tags `v*` (`v*`, `debian-v*`, `alpine-v*`) **ne sont pas destinés à la production**. Ils ne sont jamais reconstruits après le push du tag et sont publiés uniquement pour la provenance de build et l'attestation d'intégrité des sources.

## Exécuter un conteneur relay

Un fichier Docker Compose d'exemple est inclus dans `contrib/docker/docker-compose.yml` :

```bash
docker compose -f contrib/docker/docker-compose.yml up -d
```

Définissez `LLARP_PUBLIC_IP` avec l'adresse IP publique de votre relay avant de le démarrer. Le conteneur écoute sur le port UDP `1090` et stocke les données persistantes dans `/data`. Pour profiter des reconstructions de sécurité quotidiennes, récupérez l'image et redémarrez le conteneur régulièrement :

```bash
docker compose -f contrib/docker/docker-compose.yml pull
docker compose -f contrib/docker/docker-compose.yml up -d
```
