# ¿Qué hace realmente LLARP?

> *Nota: Esta documentación fue traducida automáticamente con Google Gemini Neon Extra.*

LLARP es una red IP unicast autenticada y enrutada mediante onion routing. Expone un túnel IP al usuario y proporciona un resolvedor DNS que mapea nombres `.loki` y `.snode` a un rango IP definido por el usuario.

LLARP permite a los usuarios tunelizar rangos IP arbitrarios hacia una dirección `.loki` que actúa como intermediario de túnel a través de otro cliente LLARP. Esto se conoce comúnmente como «nodo de salida» (exit node), aunque el mapeo de salidas en LLARP es más genérico que una salida VPN típica de un solo salto.

El nombre `.snode` hace referencia a un router de la red mediante su clave pública ed25519.

El nombre `.loki` hace referencia a un cliente que publica su introducción de forma anónima en la red mediante su clave pública ed25519. Es posible escribir y buscar nombres `.loki` cortos, pero el manejador de nombres DHT actual devuelve un mapeo vacío, así que utiliza la dirección `.loki` completa en zbase32.

# ¿Cómo uso LLARP?

Compila e inicia el daemon tal como se describe en [install.md](install.md). El archivo de configuración por defecto es `llarpd.ini`.

Configura el resolvedor DNS del sistema para usar el resolvedor proporcionado por LLARP. Asegúrate de que el servidor DNS upstream que LLARP usa para nombres externos esté configurado como desees. Consulta la sección `[dns]` de `llarpd.ini`: `bind=` y `upstream=`.

En Linux, la dirección de escucha DNS por defecto es `127.3.2.1:53`. Las compilaciones con soporte para systemd también escuchan en `127.0.0.1:0`. En otras plataformas el valor por defecto es `127.0.0.1:53`.

Configura un proveedor de salida si deseas tunelizar tráfico IP a través de LLARP. Esto está desactivado por defecto. Para habilitar una salida, consulta la sección `[network]` de `llarpd.ini` y agrega una o más líneas `exit-node=` con la dirección `.loki` completa en zbase32 del exit. Cada entrada `exit-node` mapea un rango IP, siendo por defecto todas las direcciones. El tráfico hacia una IP de destino se envía a través de una salida cuyo rango contenga esa dirección. Si varias salidas coinciden, se elige una y se reutiliza para ese destino.

El aislamiento por flujo (`ip + proto/port`) no está implementado.

# ¿Puedo ejecutar LLARP en un router SOHO?

Sí, y es una forma muy práctica de ejecutarlo.

En el lado de LLARP:

* Define los rangos IP para `.loki` y `.snode` de forma estática con `[network] ifaddr=`
* Define la interfaz de red usada por LLARP con `[network] ifname=`
* Vincula el socket DNS a una dirección accesible desde el router con `[dns] bind=`

En el lado del router:

* Reenvía las consultas `.loki` y `.snode` al resolvedor DNS de LLARP
* Usa DHCP para anunciar al router como el resolvedor DNS de la LAN
* Asegúrate de que los rangos IP de LLARP sean accesibles desde la LAN
* Si utilizas un exit, asegúrate de que el tráfico de la LAN que debe tunelizarse se reenvíe a la interfaz de LLARP
