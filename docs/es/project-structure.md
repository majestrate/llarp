# Estructura del proyecto LLARP

> *Nota: Esta documentación fue traducida automáticamente con Google Gemini Neon Extra.*

Este es un mapa de alto nivel de la estructura actual del código.

## Distribución de nivel superior

* `/daemon`: ejecutable `llarpd`
* `/include`: cabeceras públicas y semi-internas (`llarp.hpp`)
* `/llarp`: biblioteca principal del protocolo y plataforma
* `/crypto`: fuentes de NTRU / libntrup usadas por la biblioteca de criptografía
* `/jni`: enlaces JNI para Android
* `/test`: pruebas unitarias y el submódulo Catch2
* `/cmake`: módulos de CMake
* `/docs`: documentación de usuario y desarrollador
* `/external`: submódulos incluidos
* `/contrib`: empaquetado, bootstrap, DNS y scripts auxiliares

## Ejecutable LLARP `(/daemon)`

* `main.cpp`: punto de entrada de `llarpd`, argumentos CLI, generación de configuración

## Cabeceras públicas de LLARP `(/include)`

* `llarp.hpp`: cabecera C++ semi-interna para ejecutables de LLARP

## Biblioteca principal de LLARP `(/llarp)`

* `/llarp`: unidades de compilación restantes como context, nodedb y bootstrap
* `/llarp/android`: capas de compatibilidad para la plataforma Android
* `/llarp/config`: estructuras de configuración, generación, análisis y validación
* `/llarp/consensus`: consenso de red y pruebas entre relays
* `/llarp/constants`: constantes en tiempo de compilación y rutas por defecto
* `/llarp/crypto`: interfaz e implementación criptográfica
* `/llarp/dht`: estructuras de mensajes DHT, análisis, validación y manejadores
* `/llarp/dns`: analizadores de paquetes DNS, resolvedor, servidor, reescritor, interceptor
* `/llarp/encoding`: bencode y utilidades de codificación relacionadas
* `/llarp/ev`: interfaces e implementaciones del bucle de eventos
* `/llarp/exit`: backend de sesiones de nodo de salida usado cuando un cliente activa `[network] exit=true`
* `/llarp/handlers`: frontends de endpoints de paquetes (`tun`, `exit` para `.snode` y `null`)
* `/llarp/iwp`: protocolo de red sobre UDP usado entre nodos LLARP
* `/llarp/layers`: stubs de capas usados en la refactorización actual
* `/llarp/link`: comunicación de capa de enlace nodo a nodo
* `/llarp/linux`: utilidades específicas de Linux, incluida integración DNS con sd-bus
* `/llarp/messages`: análisis y manejo de mensajes de capa de enlace
* `/llarp/net`: utilidades de direcciones IP, rangos IP y sockaddr
* `/llarp/path`: lógica de rutas onion para clientes y relays
* `/llarp/router`: objetos de ejecución del router
* `/llarp/routing`: mensajes enrutados mediante onion routing enviados por rutas
* `/llarp/runtime`: actores con corrutinas y utilidades de tareas
* `/llarp/serialize`: utilidades de serialización de mensajes
* `/llarp/service`: backend de endpoints `.loki`
* `/llarp/util`: funciones de utilidad
* `/llarp/vpn`: implementación de túnel para cada plataforma conectada

## Relaciones entre componentes

### `/llarp/service` / `/llarp/handlers` / `/llarp/exit`

El tráfico sobre LLARP tiene un frontend y un backend.

El backend envía y recibe datos dentro de LLARP usando formatos internos a través de rutas. Gestiona el control de flujo, búsquedas, tiempos de espera, conmutación y el estado de sesión de LLARP.

El frontend traduce paquetes IP del sistema operativo hacia el backend, y escribe las cargas útiles del backend de vuelta al sistema operativo como paquetes IP.

El tráfico de cliente usa el backend `.loki` en `/llarp/service` con el frontend `tun`. El tráfico `.snode` de relay usa el frontend `handlers/exit`. Actuar como salida hacia internet usa `/llarp/exit`.

También existe un frontend `null` que no hace nada.

### `/llarp/ev` / `/llarp/net` / `/llarp/vpn`

Contienen la mayoría de las partes específicas del sistema operativo y la plataforma. `MakeNativePlatform` actualmente conecta Linux, Android y Apple. FreeBSD no tiene plataforma VPN. Las cabeceras de túnel de Windows están presentes pero no seleccionadas.

### `/llarp/link` / `/llarp/iwp`

Lógica de tráfico nodo a nodo y protocolo de red sobre UDP.

## Bibliotecas incluidas `(/external)`

Submódulos actuales:

* `CLI11`
* `fmt`
* `spdlog`

`test/Catch2` es un submódulo de pruebas separado.

## Contrib `(/contrib)`

* `/contrib/format.sh`: auxiliar de clang-format 23; también ejecuta swiftformat cuando está instalado
* `/contrib/NetworkManager`: fragmento de dnsmasq para `.loki` / `.snode`
* `/contrib/apparmor`: perfil de AppArmor para `llarpd`
* `/contrib/systemd`: archivo de ejemplo `llarp.service`
* `/contrib/systemd-resolved`: archivos polkit y drop-in de resolved
* `/contrib/lokinet-resolvconf`: script auxiliar de resolvconf
* `/contrib/bootstrap`: archivos bootstrap firmados y generador de listas
* `/contrib/configs`: fragmentos `.ini` de ejemplo
* `/contrib/docker`: entrypoint de contenedor y configuración de ejemplo
* `/contrib/ci`: scripts auxiliares de CI heredados
* `/contrib/cross` y `/contrib/cross.sh`: utilidades de compilación cruzada
* `/contrib/android.sh` y `/contrib/android-configure.sh`
* `/contrib/py`: utilidades en Python, incluido keygen
