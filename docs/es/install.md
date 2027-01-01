# Plataformas soportadas

> *Nota: Esta documentación fue traducida automáticamente con Google Gemini Neon Extra.*

Nivel 1:

* [Linux](#linux-install) (amd64/arm64)
* [FreeBSD](#freebsd-install)

Nivel 2:

* [Android](#apk-install) (se necesita mantenedor)

No se ofrecen compilaciones oficiales para:

* [Windows](#windows-install)
* [MacOS](#macos-install)
* iPhone
* Homebrew

El código de plataforma VPN para Apple aún existe en el repositorio, pero macOS no es un objetivo de lanzamiento soportado oficialmente.

# Compilación

Requisitos de compilación:

* Git
* CMake >= 3.21
* Un compilador compatible con C++20
* pkg-config
* libuv
* libsodium >= 1.0.18
* libcrypt / libxcrypt en Linux, salvo que se use `WITH_LIBCRYPT=OFF` o una compilación estática. En Debian y Ubuntu el paquete de desarrollo es `libcrypt-dev`. CMake también activa `WITH_LIBCRYPT=ON` por defecto en macOS.
* automake, autoconf y libtool cuando se usa `-DBUILD_STATIC_DEPS=ON`

Opcionales:

* libsystemd (integración con systemd en Linux; CMake lo activa cuando detecta libsystemd)
* libjemalloc
* libgeoip
* ninja, ccache

Los submódulos incluidos proporcionan CLI11, fmt, spdlog y Catch2 cuando no se utilizan paquetes adecuados del sistema.

`-DBUILD_STATIC_DEPS=ON` descarga libuv y libsodium, activa `STATIC_LINK` y desactiva systemd, GeoIP, jemalloc y el valor por defecto de libcrypt.

## Linux <span id="linux-install" />

Linux es la plataforma con mejor soporte. Compila desde el código fuente mediante git.

En Debian, instala los siguientes paquetes:

    $ sudo apt install build-essential cmake git pkg-config automake autoconf libtool libuv1-dev libsodium-dev libcrypt-dev libsystemd-dev libgeoip-dev libjemalloc-dev

Clona el repositorio git y compila:

    $ git clone --recursive https://github.com/majestrate/llarp
    $ cmake -B llarp/build -S llarp -DCMAKE_BUILD_TYPE=Release -DBUILD_SHARED_LIBS=OFF
    $ cmake --build llarp/build -j$(nproc)

Si faltan libuv o libsodium en el sistema, CMake puede descargarlos y compilarlos:

    $ cmake -B llarp/build -S llarp -DCMAKE_BUILD_TYPE=Release -DBUILD_STATIC_DEPS=ON

Para compilaciones portables no nativas dirigidas a CPUs `x86-64-v3` (AVX2/FMA/BMI2), pasa `-DNATIVE_BUILD=OFF -DWITH_X86_64_V3=ON`.

Para instalar el binario:

    $ sudo cmake --install llarp/build

En Linux, `WITH_SETCAP=ON` está activado por defecto. La instalación ejecuta `setcap cap_net_admin,cap_net_bind_service=+eip` sobre `llarpd`. Si falta `setcap`, CMake omite la instalación del binario a menos que pases `-DWITH_SETCAP=OFF`.

Puedes encontrar una unidad de systemd de ejemplo en `contrib/systemd/llarp.service`. Esa unidad se ejecuta como el usuario `_llarp`.

### Pruebas unitarias

    $ cmake -B llarp/build -S llarp -DCMAKE_BUILD_TYPE=Debug -DWITH_TESTS=ON
    $ cmake --build llarp/build -j$(nproc)
    $ cmake --build llarp/build --target check

### Docker

Inicializa los submódulos antes de construir las imágenes:

    $ git submodule update --init --recursive
    $ docker build -t llarp .
    $ docker build -t llarp:alpine -f Dockerfile.alpine .
    $ docker build -t llarp:testnet -f Dockerfile.testnet .

La imagen de Debian compila con la configuración por defecto de libcrypt en Linux. La imagen de Alpine pasa `-DWITH_LIBCRYPT=OFF`. Ambas imágenes de producción inician `contrib/docker/entrypoint.sh`, que ejecuta `llarpd -r`. `Dockerfile.testnet` construye la variante de red de pruebas local con herramientas de diagnóstico/benchmarking de red y `contrib/docker/testnet/entrypoint.sh` para usar con `contrib/docker/testnet/docker-compose.yml`.

## FreeBSD <span id="freebsd-install" />

FreeBSD actualmente no cuenta con código de plataforma VPN. El daemon puede compilarse, pero la creación de la interfaz de túnel fallará en tiempo de ejecución.

    $ pkg install cmake git pkgconf libuv libsodium
    $ git clone --recursive https://github.com/majestrate/llarp
    $ cmake -B llarp/build -S llarp -DCMAKE_BUILD_TYPE=Release
    $ cmake --build llarp/build -j$(sysctl -n hw.ncpu)

instalar (root):

    # cmake --install llarp/build

## Windows / MacOS / Android <span id="windows-install" />  <span id="macos-install" /> <span id="apk-install" />

Las compilaciones oficiales para Windows y macOS han sido descontinuadas.

La compilación del APK de Android necesita un mantenedor. El repositorio aún contiene código fuente de VPN y JNI para Android en `llarp/vpn/` y `jni/`.

## Ejecución

El binario del daemon es `llarpd`.

Generar una configuración de cliente por defecto y salir:

    $ llarpd -g

Generar una configuración de relay/router:

    $ llarpd -r -g

Sobrescribir una configuración existente:

    $ llarpd -f -g

Ejecutar con la configuración por defecto:

    $ llarpd

Ejecutar con una ruta de configuración explícita:

    $ llarpd /ruta/a/llarpd.ini

Rutas por defecto:

| Usuario | Directorio de datos | Archivo de configuración |
| --- | --- | --- |
| root | `/var/lib/llarpd` | `/var/lib/llarpd/llarpd.ini` |
| no root | `~/.llarpd` | `~/.llarpd/llarpd.ini` |

Cambia el directorio de datos con `[router] data-dir=` o `LLARP_DATA_DIR`. El directorio de datos ya debe existir cuando se carga la configuración.

En el primer inicio sin una ruta de configuración, `llarpd` crea la configuración por defecto si aún no existe. Una ruta de configuración explícita ya debe existir a menos que pases `-g`.

Se carga un archivo de bootstrap desde `<data-dir>/bootstrap.signed` cuando no hay otras fuentes de bootstrap configuradas. Si esa lista sigue vacía, se utilizan los datos de bootstrap de respaldo compilados desde `contrib/bootstrap/`.

Crear una interfaz de túnel requiere `CAP_NET_ADMIN` (y normalmente `CAP_NET_BIND_SERVICE` para DNS). En Linux, `cmake --install` puede aplicar esas capacidades con `setcap` cuando `WITH_SETCAP=ON`.

## Contenedores relay

El despliegue de relay recomendado es el contenedor publicado `ghcr.io/majestrate/llarp:latest` (Debian) o `ghcr.io/majestrate/llarp:latest-alpine` (Alpine), que siguen las [recompilaciones nocturnas de seguridad](docker.md#release-cadence) de la rama `release`. Consulta [Imágenes Docker y canales de lanzamiento](docker.md) para ver todas las etiquetas disponibles. Hay un archivo Compose de ejemplo en `contrib/docker/docker-compose.yml`:

    $ docker compose -f contrib/docker/docker-compose.yml up

Configura `LLARP_PUBLIC_IP` con la dirección pública del relay antes de iniciarlo. El ejemplo expone el puerto UDP 1090 y guarda los datos en tiempo de ejecución en el volumen `data`. El entrypoint del contenedor ejecuta `llarpd -r`.

## Empaquetado para distribuciones <span id="mom-cancel-my-meetings-arch-linux-broke-again" />

Si deseas mantener un paquete para tu distribución, háznoslo saber abriendo un issue en GitHub.

Tenemos una [red IRC](ircs://irc.lokinet.io/llarp); si planeas empaquetar este software, conéctate allí también.

Actualmente no disponemos de ningún paquete oficial para distribuciones.

Si encuentras un problema en un paquete mantenido por terceros, abre un reporte con el mantenedor de ese paquete y redirígelo a nuestros issues de GitHub.
