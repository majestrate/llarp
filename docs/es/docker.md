# Imágenes Docker y canales de lanzamiento

> *Nota: Esta documentación fue traducida automáticamente con Google Gemini Neon Extra.*

Las imágenes de contenedor precompiladas de `llarpd` se publican en GitHub Container Registry:

```
ghcr.io/majestrate/llarp:<tag>
```

Cada imagen publicada incluye una atestación de compilación firmada para que puedas verificar que fue compilada desde este repositorio.

## ¿Por qué se recompilan los canales de lanzamiento cada noche?

<span id="release-cadence"></span>

Incluso cuando `llarpd` en sí no ha cambiado, el sistema operativo y las bibliotecas del sistema dentro de una imagen de contenedor (como los paquetes de Debian o Alpine) reciben correcciones de seguridad frecuentes. Las herramientas de seguridad automatizadas y asistidas por IA han aumentado significativamente la velocidad a la que se descubren y corrigen nuevas vulnerabilidades en estos paquetes base.

Para asegurar que esos parches de seguridad lleguen rápidamente a los nodos en ejecución, los tres canales (`release`, `stable` y `dev`) se recompilan todas las noches a las `00:00 UTC` sobre las imágenes base más recientes. Descargar regularmente una etiqueta de canal nightly mantiene actualizados tanto a `llarpd` como a los paquetes del sistema operativo subyacente sin esperar un nuevo lanzamiento de LLARP.

## Variantes de imagen

Se publican dos variantes de Linux para cada canal:

| Variante | Dockerfile | Imagen base | Prefijo de etiqueta |
| --- | --- | --- | --- |
| Debian (por defecto) | `Dockerfile` | `debian:stable-slim` | ninguno, o `debian-` |
| Alpine | `Dockerfile.alpine` | `alpine:latest` | `alpine-` |

Ambas imágenes ejecutan `llarpd -r` (modo relay) por defecto mediante `contrib/docker/entrypoint.sh`.

## ¿Qué etiqueta debo usar?

* **Ejecutar un relay en producción**: Usa `latest` (Debian) o `latest-alpine` (Alpine). Ambas siguen las compilaciones nocturnas de la rama `release`, por lo que obtienes código estable de LLARP junto con actualizaciones diarias de seguridad del sistema operativo.
* **Probar próximos lanzamientos (`stable`)**: Usa `nightly-stable` (Debian) o `alpine-nightly-stable` (Alpine).
* **Probar cambios de última hora (`dev`)**: Usa `nightly` / `nightly-dev` / `alpine-nightly` (recompiladas a diario), o `dev` / `alpine-dev` (recompiladas en cada commit).
* **No uses etiquetas `v*` en producción**: Las etiquetas de versión como `v1.2.3` son instantáneas congeladas que nunca reciben recompilaciones de seguridad de la imagen base. Existen únicamente para procedencia y verificación de integridad del código fuente.

## Todos los canales y etiquetas

### Alias `latest`

Estas etiquetas siempre apuntan a la compilación nocturna más reciente de la rama `release`:

| Etiqueta | Apunta a | Variante |
| --- | --- | --- |
| `latest`, `latest-release` | `nightly-release` | Debian |
| `latest-debian`, `latest-debian-release` | `debian-nightly-release` | Debian |
| `latest-alpine`, `latest-alpine-release` | `alpine-nightly-release` | Alpine |

### Canales nightly

Recompilados a diario a las `00:00 UTC` a partir de las imágenes base más recientes (`.github/workflows/nightly.yaml`):

| Canal | Rama git | Etiquetas Debian | Etiquetas Alpine |
| --- | --- | --- | --- |
| `release` | `release` | `nightly-release`, `debian-nightly-release`, `latest`, `latest-debian`, `latest-release`, `latest-debian-release` | `alpine-nightly-release`, `latest-alpine`, `latest-alpine-release` |
| `stable` | `stable` | `nightly-stable`, `debian-nightly-stable` | `alpine-nightly-stable` |
| `dev` | `dev` | `nightly`, `nightly-dev`, `debian-nightly`, `debian-nightly-dev` | `alpine-nightly`, `alpine-nightly-dev` |

`nightly` y `debian-nightly` son alias que apuntan exactamente a la misma imagen que `nightly-dev` (y `alpine-nightly` apunta a la misma imagen que `alpine-nightly-dev`).

### Etiquetas por commit y de versión

Compiladas por CI (`.github/workflows/CI.yaml`) cada vez que se sube código a `release`, `stable`, `dev` o a una etiqueta git `v*`:

| Disparador | Etiquetas Debian | Etiquetas Alpine |
| --- | --- | --- |
| Push a `release` | `release`, `debian-release` | `alpine-release` |
| Push a `stable` | `stable`, `debian-stable` | `alpine-stable` |
| Push a `dev` | `dev`, `debian-dev` | `alpine-dev` |
| Etiqueta git `v*` (p. ej. `v1.2.3`) | `v1.2.3`, `debian-v1.2.3` | `alpine-v1.2.3` |

> **Nota:** Las etiquetas `v*` (`v*`, `debian-v*`, `alpine-v*`) **no son para uso en producción**. Nunca se vuelven a compilar después de subir la etiqueta y se publican únicamente para procedencia de compilación y atestación de integridad del código fuente.

## Ejecutar un contenedor relay

Se incluye un archivo de ejemplo de Docker Compose en `contrib/docker/docker-compose.yml`:

```bash
docker compose -f contrib/docker/docker-compose.yml up -d
```

Configura `LLARP_PUBLIC_IP` con la dirección IP pública de tu relay antes de iniciarlo. El contenedor escucha en el puerto UDP `1090` y almacena los datos persistentes en `/data`. Para recibir las recompilaciones diarias de seguridad, descarga la imagen y reinicia el contenedor regularmente:

```bash
docker compose -f contrib/docker/docker-compose.yml pull
docker compose -f contrib/docker/docker-compose.yml up -d
```
