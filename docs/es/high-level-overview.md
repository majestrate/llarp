# Cómo funciona LLARP

> *Nota: Esta documentación fue traducida automáticamente con Google Gemini Neon Extra.*

LLARP es una red de enrutado onion de capa 3. Los clientes y relays utilizan un protocolo de red sobre UDP, construyen rutas de múltiples saltos y transportan paquetes IP dentro de esas rutas.

## Roles

* Un **cliente** ejecuta `llarpd` en el modo por defecto. Publica una dirección `.loki`, busca otros clientes y salidas, y envía tráfico a través de rutas.
* Un **relay** ejecuta `llarpd -r`. Los relays forman el conjunto público de saltos, participan en la DHT y reenvían el tráfico de las rutas. Un relay se direcciona como `<zbase32-identity>.snode`.

La red no requiere stake: los relays no necesitan bloquear fondos en una blockchain ni registrarse como nodos de servicio.

## Rutas y tráfico

Un cliente mantiene varias rutas. Cada ruta es una secuencia de relays. Los paquetes se envuelven en capas de cifrado para que cada salto solo pueda ver el salto anterior y el siguiente.

El tráfico de las rutas transporta:

* Consultas DHT para contactos de relays e introducciones `.loki`
* Tráfico de sesión hacia otro cliente `.loki`
* Tráfico hacia un relay `.snode`
* Tráfico de salida (exit), cuando el cliente ha configurado uno o más valores `exit-node`

Por defecto, un cliente no envía tráfico hacia la internet abierta a través de un exit. Los proveedores de salida los elige el usuario. Consulta [ideal-ux.md](ideal-ux.md) y [exit-setup.md](exit-setup.md).

## Nombres y DNS

Las aplicaciones usan LLARP mediante una interfaz TUN y un resolvedor DNS local. Los nombres `.loki` y `.snode` se responden localmente y se mapean a direcciones en el túnel. Otros nombres se reenvían al resolvedor upstream configurado.

Consulta [dns-overview.md](dns-overview.md).

## Lo que este documento no cubre

La evasión de bloqueos no es actualmente una característica del protocolo. Los nombres `.loki` cortos pueden analizarse, pero el manejador DHT de búsqueda de nombres actualmente devuelve un mapeo vacío, por lo que dichos nombres no deben considerarse un sistema público de nombres funcional.
