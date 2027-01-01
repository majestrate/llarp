# Docker-образы и каналы релизов

> *Примечание: эта документация была автоматически переведена с помощью Google Gemini Neon Extra.*

Готовые контейнерные образы `llarpd` публикуются в GitHub Container Registry:

```
ghcr.io/majestrate/llarp:<tag>
```

Каждый опубликованный образ включает подписанную аттестацию сборки, позволяющую убедиться, что он собран из этого репозитория.

## Почему каналы релизов пересобираются каждую ночь?

<span id="release-cadence"></span>

Даже когда сам `llarpd` не менялся, операционная система и системные библиотеки внутри контейнерного образа (например, пакеты Debian или Alpine) регулярно получают исправления безопасности. Автоматизированные инструменты и средства анализа безопасности с поддержкой ИИ значительно ускорили обнаружение и исправление новых уязвимостей в этих базовых пакетах.

Чтобы такие исправления безопасности быстро доходили до работающих узлов, все три канала (`release`, `stable` и `dev`) пересобираются каждую ночь в `00:00 UTC` поверх последних базовых образов. Регулярное обновление образа из ночного канала поддерживает в актуальном состоянии и `llarpd`, и системные пакеты ОС без ожидания нового релиза LLARP.

## Варианты образов

Для каждого канала публикуются два варианта Linux:

| Вариант | Dockerfile | Базовый образ | Префикс тега |
| --- | --- | --- | --- |
| Debian (по умолчанию) | `Dockerfile` | `debian:stable-slim` | нет, или `debian-` |
| Alpine | `Dockerfile.alpine` | `alpine:latest` | `alpine-` |

Оба образа по умолчанию запускают `llarpd -r` (режим relay) через `contrib/docker/entrypoint.sh`.

## Какой тег выбрать?

* **Запуск relay в продакшене**: используйте `latest` (Debian) или `latest-alpine` (Alpine). Оба тега отслеживают ночные пересборки ветки `release`, обеспечивая стабильный код LLARP и ежедневные обновления безопасности ОС.
* **Тестирование готовящихся релизов (`stable`)**: используйте `nightly-stable` (Debian) или `alpine-nightly-stable` (Alpine).
* **Тестирование последних изменений (`dev`)**: используйте `nightly` / `nightly-dev` / `alpine-nightly` (пересобираются ежедневно) либо `dev` / `alpine-dev` (пересобираются на каждый коммит).
* **Не используйте теги `v*` в продакшене**: теги версий вроде `v1.2.3` — это замороженные снимки, для которых никогда не выполняются пересборки безопасности базового образа. Они предназначены только для отслеживания происхождения и проверки целостности исходного кода.

## Все каналы и теги

### Псевдонимы `latest`

Эти теги всегда указывают на самую свежую ночную сборку ветки `release`:

| Тег | Указывает на | Вариант |
| --- | --- | --- |
| `latest`, `latest-release` | `nightly-release` | Debian |
| `latest-debian`, `latest-debian-release` | `debian-nightly-release` | Debian |
| `latest-alpine`, `latest-alpine-release` | `alpine-nightly-release` | Alpine |

### Ночные каналы

Пересобираются ежедневно в `00:00 UTC` из самых свежих базовых образов (`.github/workflows/nightly.yaml`):

| Канал | Ветка git | Теги Debian | Теги Alpine |
| --- | --- | --- | --- |
| `release` | `release` | `nightly-release`, `debian-nightly-release`, `latest`, `latest-debian`, `latest-release`, `latest-debian-release` | `alpine-nightly-release`, `latest-alpine`, `latest-alpine-release` |
| `stable` | `stable` | `nightly-stable`, `debian-nightly-stable` | `alpine-nightly-stable` |
| `dev` | `dev` | `nightly`, `nightly-dev`, `debian-nightly`, `debian-nightly-dev` | `alpine-nightly`, `alpine-nightly-dev` |

`nightly` и `debian-nightly` являются псевдонимами, указывающими ровно на тот же образ, что и `nightly-dev` (а `alpine-nightly` указывает на тот же образ, что и `alpine-nightly-dev`).

### Теги по коммитам и версиям

Собираются в CI (`.github/workflows/CI.yaml`) при каждом push в `release`, `stable`, `dev` или при создании git-тега `v*`:

| Триггер | Теги Debian | Теги Alpine |
| --- | --- | --- |
| Push в `release` | `release`, `debian-release` | `alpine-release` |
| Push в `stable` | `stable`, `debian-stable` | `alpine-stable` |
| Push в `dev` | `dev`, `debian-dev` | `alpine-dev` |
| Git-тег `v*` (например, `v1.2.3`) | `v1.2.3`, `debian-v1.2.3` | `alpine-v1.2.3` |

> **Примечание:** теги `v*` (`v*`, `debian-v*`, `alpine-v*`) **не предназначены для продакшена**. Они никогда не пересобираются после публикации тега и выпускаются исключительно для подтверждения происхождения сборки и целостности исходного кода.

## Запуск контейнера relay

Пример файла Docker Compose находится в `contrib/docker/docker-compose.yml`:

```bash
docker compose -f contrib/docker/docker-compose.yml up -d
```

Перед запуском задайте в `LLARP_PUBLIC_IP` публичный IP-адрес вашего relay. Контейнер слушает UDP-порт `1090` и хранит постоянные данные в `/data`. Чтобы получать ежедневные пересборки безопасности, регулярно обновляйте образ и перезапускайте контейнер:

```bash
docker compose -f contrib/docker/docker-compose.yml pull
docker compose -f contrib/docker/docker-compose.yml up -d
```
